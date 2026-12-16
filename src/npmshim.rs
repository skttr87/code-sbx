//! `npm` / `npx` launchers (M022 Step 1b).
//!
//! `tools\npm-bin\npm.exe` and `tools\npm-bin\npx.exe` are copies of code-sbx.exe (sandbox read/execute only, staged
//! like the `cmd` shim) that dispatch on their file name. Each starts `tools\node\node.exe` with
//! `--preserve-symlinks --preserve-symlinks-main --require "<nul-fallback.js>"`, then `tools\npm\bin\npm-cli.js`
//! (`npx-cli.js`), then the raw command-line tail after token 0 (verbatim). Why an exe and not a `.cmd`: Node
//! `spawn('npx')` without a shell, Python `subprocess.run(['npm'])` and CreateProcess all find an `.exe` through
//! PATH; `.cmd` wrappers fail there as on stock Windows. Why the flags on the command line: npm run from `tools\`
//! dies `EPERM lstat 'D:\'` without them, and the session sets no NODE_OPTIONS (it would change module resolution
//! for the user's own programs). The NUL preload is needed because sbx-shell and other non-IDE spawns do not carry
//! the IDE server's NODE_OPTIONS. Std handles, environment and working folder pass through (see
//! `cmdshim::run_passthrough`); the exit code is the child's.
//!
//! Cache and global prefix live on the workspace drive (`X:\.npm\cache`, `X:\.npm\global`): npm's Arborist
//! lstats every ancestor of those folders, which fails below the dist (M022 1a spike).

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Folder below `tools\` (inherits the sandbox RX grant of `tools\`).
pub const NPM_BIN_DIR: &str = "npm-bin";
pub const NPM_EXE_NAME: &str = "npm.exe";
pub const NPX_EXE_NAME: &str = "npx.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Npm,
    Npx,
}

impl Tool {
    /// The tool a staged copy stands for, from its file stem (case-insensitive).
    pub fn from_stem(stem: &str) -> Option<Tool> {
        match stem.to_ascii_lowercase().as_str() {
            "npm" => Some(Tool::Npm),
            "npx" => Some(Tool::Npx),
            _ => None,
        }
    }

    fn cli_name(self) -> &'static str {
        match self {
            Tool::Npm => "npm-cli.js",
            Tool::Npx => "npx-cli.js",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tool::Npm => "npm",
            Tool::Npx => "npx",
        }
    }
}

/// `<dist>\tools\npm` (the tarball's `package\` folder, installed by setup)
pub fn npm_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join("npm")
}

/// `<dist>\tools\npm\bin\npm-cli.js` or `npx-cli.js`
pub fn cli_js(dist_root: &Path, tool: Tool) -> PathBuf {
    npm_dir(dist_root).join("bin").join(tool.cli_name())
}

pub fn node_exe(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join("node").join("node.exe")
}

/// `<dist>\tools\npm-bin`
pub fn npm_bin_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join(NPM_BIN_DIR)
}

/// Whether setup installed npm (the PATH entries, the env and the launchers only exist then).
pub fn npm_installed(dist_root: &Path) -> bool {
    cli_js(dist_root, Tool::Npm).is_file()
}

/// Copy `src` to `<dist>\tools\npm-bin\{npm.exe,npx.exe}` (skipped when the bytes match, see `stage_copy`).
pub fn stage_npm_launchers(dist_root: &Path, src: &Path) -> Result<PathBuf, String> {
    let dir = npm_bin_dir(dist_root);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    for name in [NPM_EXE_NAME, NPX_EXE_NAME] {
        crate::stage_copy(src, &dir.join(name))?;
    }
    Ok(dir)
}

fn is_ws(c: u16) -> bool {
    c == u16::from(b' ') || c == u16::from(b'\t')
}

/// `"<node.exe>" <flags> --require "<preload>" "<cli.js>"` + the verbatim tail (a blank is put in front of a tail
/// that does not start with one; no NUL).
pub fn node_command_line(dist_root: &Path, tool: Tool, tail: &[u16]) -> Vec<u16> {
    let head = format!(
        "\"{}\" {} \"{}\"",
        node_exe(dist_root).display(),
        crate::nul_fallback::node_options(crate::ide_server::NODE_OPTIONS, dist_root),
        cli_js(dist_root, tool).display()
    );
    let mut v: Vec<u16> = head.encode_utf16().collect();
    if tail.first().is_some_and(|c| !is_ws(*c)) {
        v.push(u16::from(b' '));
    }
    v.extend_from_slice(tail);
    v
}

/// The dist folder of a launcher at `<dist>\tools\npm-bin\<name>.exe`.
fn dist_of_launcher(exe: &Path) -> Option<PathBuf> {
    let s = exe.to_string_lossy();
    let p = PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string());
    Some(p.parent()?.parent()?.parent()?.to_path_buf())
}

/// Entry point of the staged `npm.exe` / `npx.exe`: returns node's exit code.
pub fn run_npm_launcher(tool: Tool) -> i32 {
    let label = tool.label();
    let Some(dist) = std::env::current_exe().ok().and_then(|e| dist_of_launcher(&e)) else {
        eprintln!("{label} (code-sbx): cannot find the code-sbx folder of this launcher");
        return 1;
    };
    let (node, cli) = (node_exe(&dist), cli_js(&dist, tool));
    if !node.is_file() || !cli.is_file() {
        eprintln!("{label} (code-sbx): {} is missing; run code-sbx.exe setup", if node.is_file() { cli.display() } else { node.display() });
        return 1;
    }
    let raw = crate::cmdshim::raw_command_line();
    let mut cl = node_command_line(&dist, tool, crate::cmdshim::cmd_tail(&raw));
    cl.push(0);
    let mut app: Vec<u16> = node.as_os_str().encode_wide().collect();
    app.push(0);
    crate::cmdshim::run_passthrough(label, &node.display().to_string(), &app, cl)
}

/// `<L>:\.npm` for a workspace drive root such as `X:\` (`X:\.npm`).
pub fn drive_npm_root(drive_root: &str) -> String {
    format!(r"{}\.npm", drive_root.trim_end_matches('\\'))
}

/// `X:\.npm\global`, the global prefix (npm puts the bin shims of `npm install -g` into its root).
pub fn global_prefix(drive_root: &str) -> String {
    format!(r"{}\global", drive_npm_root(drive_root))
}

/// The session variables for npm, once the workspace drive letter is known (empty when npm is not installed):
/// cache and prefix on the drive, the user config in the sandbox home, and PATH with the global prefix appended.
/// `path` is the PATH of the current environment block.
pub fn session_vars(dist_root: &Path, drive_root: &str, path: Option<&str>) -> Vec<(String, String)> {
    if !npm_installed(dist_root) {
        return Vec::new();
    }
    let root = drive_npm_root(drive_root);
    let mut v = vec![
        ("npm_config_cache".to_string(), format!(r"{root}\cache")),
        ("npm_config_prefix".to_string(), global_prefix(drive_root)),
        (
            "NPM_CONFIG_USERCONFIG".to_string(),
            crate::env_block::sandbox_home_dir(dist_root).join(".npmrc").to_string_lossy().into_owned(),
        ),
    ];
    if let Some(p) = path {
        let g = global_prefix(drive_root);
        if !p.split(';').any(|e| e.eq_ignore_ascii_case(&g)) {
            let sep = if p.is_empty() || p.ends_with(';') { "" } else { ";" };
            v.push(("PATH".to_string(), format!("{p}{sep}{g}")));
        }
    }
    v
}

/// `block` with the npm session variables of [`session_vars`] added.
pub fn with_npm_env(block: &[u16], dist_root: &Path, drive_root: &str) -> Vec<u16> {
    let path = crate::env_block::env_value(block, "PATH");
    let vars = session_vars(dist_root, drive_root, path.as_deref());
    let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    crate::env_block::with_extra_vars(block, &pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn temp_dist(tag: &str) -> PathBuf {
        let p = std::env::current_dir().unwrap().join(".tmp").join(format!("npmshim-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn install_fake_npm(dist: &Path) {
        std::fs::create_dir_all(npm_dir(dist).join("bin")).unwrap();
        std::fs::write(cli_js(dist, Tool::Npm), b"//").unwrap();
        std::fs::create_dir_all(dist.join("tools").join("node")).unwrap();
        std::fs::write(node_exe(dist), b"x").unwrap();
    }

    #[test]
    fn the_file_stem_picks_the_tool() {
        assert_eq!(Tool::from_stem("npm"), Some(Tool::Npm));
        assert_eq!(Tool::from_stem("NPX"), Some(Tool::Npx));
        for s in ["cmd", "npm-cli", "npmx", "code-sbx", ""] {
            assert_eq!(Tool::from_stem(s), None, "{s}");
        }
    }

    #[test]
    fn the_node_line_has_the_flags_the_preload_the_cli_and_the_verbatim_tail() {
        let dist = Path::new(r"D:\a b\dist");
        let tail = |t: &str| String::from_utf16(&node_command_line(dist, Tool::Npm, &w(t))).unwrap();
        let head = r#""D:\a b\dist\tools\node\node.exe" --preserve-symlinks --preserve-symlinks-main --require "D:/a b/dist/tools/nul-fallback/nul-fallback.js" "D:\a b\dist\tools\npm\bin\npm-cli.js""#;
        assert_eq!(tail(""), head);
        assert_eq!(tail(" install -g semver"), format!("{head} install -g semver"));
        assert_eq!(tail("--version"), format!("{head} --version"));
        // the tail is not parsed or re-quoted: quotes, ampersands, odd blanks and unicode survive
        let t = "\t  run \"a b\" -- --x=\"y & z\"  ü€日本 😀  ";
        assert_eq!(tail(t), format!("{head}{t}"));
        let npx = String::from_utf16(&node_command_line(dist, Tool::Npx, &w(" -y cowsay hi"))).unwrap();
        assert!(npx.ends_with(r#""D:\a b\dist\tools\npm\bin\npx-cli.js" -y cowsay hi"#), "{npx}");
        // a lone surrogate in the tail survives (UTF-16, not a String)
        let mut raw = w(" x");
        raw.push(0xD800);
        assert_eq!(node_command_line(dist, Tool::Npm, &raw).last(), Some(&0xD800));
    }

    #[test]
    fn the_tail_after_token_zero_is_taken_from_the_raw_line() {
        let t = |s: &str| String::from_utf16(crate::cmdshim::cmd_tail(&w(s))).unwrap();
        assert_eq!(t("npm install is-number"), " install is-number");
        assert_eq!(t(r#""D:\x\tools\npm-bin\npx.exe" -y "a b""#), r#" -y "a b""#);
        assert_eq!(t(r"D:\x\tools\npm-bin\npm.exe"), "");
    }

    #[test]
    fn the_launcher_finds_its_dist_from_its_own_path() {
        assert_eq!(dist_of_launcher(Path::new(r"D:\d\tools\npm-bin\npm.exe")).unwrap(), Path::new(r"D:\d"));
        assert_eq!(dist_of_launcher(Path::new(r"\\?\D:\d\tools\npm-bin\npx.exe")).unwrap(), Path::new(r"D:\d"));
        assert_eq!(npm_bin_dir(Path::new(r"D:\d")), Path::new(r"D:\d\tools\npm-bin"));
    }

    #[test]
    fn staging_copies_both_launchers_and_refreshes_them() {
        let top = temp_dist("stage");
        let src = top.join("code-sbx.exe");
        std::fs::write(&src, b"exe-bytes").unwrap();
        let dir = stage_npm_launchers(&top.join("dist"), &src).unwrap();
        assert_eq!(dir, top.join("dist").join("tools").join("npm-bin"));
        for n in [NPM_EXE_NAME, NPX_EXE_NAME] {
            assert_eq!(std::fs::read(dir.join(n)).unwrap(), b"exe-bytes");
        }
        std::fs::write(&src, b"exe-bytes-2").unwrap();
        stage_npm_launchers(&top.join("dist"), &src).unwrap();
        assert_eq!(std::fs::read(dir.join(NPX_EXE_NAME)).unwrap(), b"exe-bytes-2");
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn session_vars_need_an_installed_npm_and_name_the_workspace_drive() {
        let dist = temp_dist("vars");
        assert!(session_vars(&dist, r"X:\", Some("A")).is_empty(), "no npm installed: nothing set");
        install_fake_npm(&dist);
        let v = session_vars(&dist, r"X:\", Some(r"C:\a;C:\b"));
        let get = |k: &str| v.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, x)| x.as_str());
        assert_eq!(get("npm_config_cache"), Some(r"X:\.npm\cache"));
        assert_eq!(get("npm_config_prefix"), Some(r"X:\.npm\global"));
        assert_eq!(
            get("NPM_CONFIG_USERCONFIG"),
            Some(dist.join("data").join("sandbox-home").join(".npmrc").to_string_lossy().as_ref())
        );
        assert_eq!(get("PATH"), Some(r"C:\a;C:\b;X:\.npm\global"));
        // already there (case-insensitive): not added twice; a trailing `;` gets no extra one
        assert_eq!(get_path(&dist, r"C:\a;x:\.NPM\global"), None);
        assert_eq!(get_path(&dist, r"C:\a;"), Some(r"C:\a;X:\.npm\global".to_string()));
        // a drive root without the backslash
        assert_eq!(global_prefix("Z:"), r"Z:\.npm\global");
        let _ = std::fs::remove_dir_all(&dist);
    }

    fn get_path(dist: &Path, path: &str) -> Option<String> {
        session_vars(dist, r"X:\", Some(path)).into_iter().find(|(k, _)| k == "PATH").map(|(_, v)| v)
    }

    #[test]
    fn the_env_block_gets_the_npm_vars_and_keeps_the_rest() {
        let dist = temp_dist("block");
        install_fake_npm(&dist);
        let mut map = std::collections::BTreeMap::new();
        map.insert("PATH".to_string(), ("PATH".to_string(), r"C:\a".to_string()));
        map.insert("KEEP".to_string(), ("Keep".to_string(), "1".to_string()));
        let block = crate::env_block::encode_utf16_env_block(&map);
        let out = String::from_utf16_lossy(&with_npm_env(&block, &dist, r"X:\"));
        for want in [r"PATH=C:\a;X:\.npm\global", r"npm_config_cache=X:\.npm\cache", r"npm_config_prefix=X:\.npm\global", "Keep=1", "NPM_CONFIG_USERCONFIG="] {
            assert!(out.contains(want), "{want} in {out}");
        }
        // without npm the block is unchanged
        let none = temp_dist("block-none");
        assert_eq!(with_npm_env(&block, &none, r"X:\"), block);
        let _ = std::fs::remove_dir_all(&dist);
        let _ = std::fs::remove_dir_all(&none);
    }

    // ------------------------------------------------------------------ host test

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, NPM_ASSET, PYTHON_ASSET};
    use crate::env_host_tests::{PS, TmpGuard, debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    /// PowerShell check run inside the sandbox (args: the workspace drive root). `CHK PASS|FAIL <name>` lines, `BAD=<n>`.
    const NPM_PS: &str = r#####"
param([string]$X)
$ErrorActionPreference = 'Continue'
$script:bad = 0
function Out1($o) { $s = ($o | Out-String).Trim() -replace '\s+', ' '; if ($s.Length -gt 240) { $s.Substring(0, 240) } else { $s } }
function Chk($name, $ok, $detail) { if (-not $ok) { $script:bad++ }; "CHK $(if ($ok) { 'PASS' } else { 'FAIL' }) ${name}: $detail" }
function Try1($name, [scriptblock]$sb, [scriptblock]$test) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = Out1 (& $sb 2>&1); $c = $LASTEXITCODE
  Chk $name (($c -eq 0) -and (& $test $o)) "exit=$c ms=$($sw.ElapsedMilliseconds) out=$o"
}
Chk 'NODE_OPTIONS is not set for the session' ([string]::IsNullOrEmpty($env:NODE_OPTIONS)) "[$env:NODE_OPTIONS]"
Chk 'npm_config_cache on the workspace drive' ($env:npm_config_cache -eq "${X}.npm\cache") $env:npm_config_cache
Chk 'npm_config_prefix on the workspace drive' ($env:npm_config_prefix -eq "${X}.npm\global") $env:npm_config_prefix
Chk 'NPM_CONFIG_USERCONFIG in the sandbox home' ($env:NPM_CONFIG_USERCONFIG -like '*\data\sandbox-home\.npmrc') $env:NPM_CONFIG_USERCONFIG
Chk 'PATH ends with the global prefix' ((($env:PATH -split ';')[-1]) -eq "${X}.npm\global") (($env:PATH -split ';')[-1])
Chk 'npm resolves to the launcher' ((Get-Command npm).Source -like '*\tools\npm-bin\npm.exe') (Get-Command npm).Source
Chk 'npx resolves to the launcher' ((Get-Command npx).Source -like '*\tools\npm-bin\npx.exe') (Get-Command npx).Source
Chk 'node resolves to our node' ((Get-Command node).Source -like '*\tools\node\node.exe') (Get-Command node).Source
Try1 'npm --version' { npm --version } { param($o) $o -eq '12.2.3' }
Try1 'npx --version' { npx --version } { param($o) $o -eq '12.2.3' }
Try1 'node -e console.log(1)' { node -e "console.log(1)" } { param($o) $o -eq '1' }
Try1 'cmd /c npm --version' { cmd /c npm --version } { param($o) $o -eq '12.2.3' }
$P = Join-Path $X 'npmproj'
New-Item -ItemType Directory -Force $P | Out-Null
Set-Location $P
Try1 'npm init -y' { npm init -y } { param($o) Test-Path (Join-Path $P 'package.json') }
Try1 'npm install is-number' { npm install is-number } { param($o) Test-Path (Join-Path $P 'node_modules\is-number\package.json') }
Try1 'require is-number' { node -e "console.log(require('is-number')(5))" } { param($o) $o -eq 'true' }
$o = Out1 (npm run nosuchscript 2>&1); $c = $LASTEXITCODE
Chk 'npm exit code passes through' ($c -ne 0) "exit=$c out=$o"
Try1 'npx -y cowsay hi' { npx -y cowsay hi 2>$null } { param($o) $o -match '< hi >' }
Try1 'npm install -g semver' { npm install -g semver } { param($o) Test-Path "${X}.npm\global\node_modules\semver\package.json" }
Try1 'semver 1.2.3' { semver 1.2.3 } { param($o) $o -eq '1.2.3' }
Try1 'semver 1.2.3 -i minor (the global bin runs)' { semver 1.2.3 -i minor } { param($o) $o -eq '1.3.0' }
"BAD=$script:bad"
"#####;

    const NPM_JS: &str = r#####"
const cp = require('child_process');
const one = (cmd, args) => new Promise((res) => {
  let out = '';
  let c;
  try { c = cp.spawn(cmd, args); } catch (e) { return res(`CHK FAIL node spawn ${cmd} (no shell): throw ${e.code}`); }
  c.on('error', (e) => res(`CHK FAIL node spawn ${cmd} (no shell): error ${e.code}`));
  c.stdout.on('data', (d) => out += d);
  c.on('close', (code) => res(`CHK ${code === 0 && /^\d+\.\d+\.\d+/.test(out.trim()) ? 'PASS' : 'FAIL'} node spawn ${cmd} --version (no shell): exit=${code} out=${out.trim()}`));
});
(async () => {
  console.log(await one('npx', ['--version']));
  console.log(await one('npm', ['--version']));
  const r = cp.spawnSync('npm', ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  console.log(`CHK ${r.status === 0 && r.stdout.trim() === '12.2.3' ? 'PASS' : 'FAIL'} node spawnSync npm --version, stdin ignore: status=${r.status} out=${(r.stdout || '').trim()} err=${r.error && r.error.code}`);
})();
"#####;

    const NPM_PY: &str = r#####"
import subprocess
bad = 0
for name in ("npm", "npx"):
    try:
        r = subprocess.run([name, "--version"], capture_output=True, text=True, timeout=120)
        ok = r.returncode == 0 and r.stdout.strip() == "12.2.3"
        detail = "exit=%s out=%r err=%r" % (r.returncode, r.stdout.strip(), r.stderr.strip()[:120])
    except Exception as e:
        ok, detail = False, repr(e)
    bad += 0 if ok else 1
    print("CHK %s python subprocess.run([%r, '--version']) (no shell): %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)
print("BAD=%d" % bad)
"#####;

    /// Host test (M022 1b): in a real session npm and npx run from PowerShell, cmd, Node `spawn` without a shell and
    /// Python `subprocess` without a shell; install, npx, global install, exit codes and the session environment.
    /// Needs the offline cache (`.tmp\m005-cache` as for the other host tests, `.tmp\m022-cache\npm-12.2.3.tgz`),
    /// network access of the session, and a fresh `cargo build` (the launchers are copies of target\debug\code-sbx.exe).
    #[test]
    #[ignore = "host: npm and npx in a real session (network)"]
    fn host_npm_and_npx_in_a_real_session() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cache = root.join(".tmp").join("m005-cache");
        let (py_tar, node, lic) = (cache.join(PYTHON_ASSET.filename), cache.join(NODE_ASSET.filename), cache.join(NODE_LICENSE_ASSET.filename));
        let npm_tgz = root.join(".tmp").join("m022-cache").join(NPM_ASSET.filename);
        assert!(py_tar.is_file() && node.is_file() && lic.is_file() && npm_tgz.is_file(), "offline cache incomplete");
        let bin = debug_exe();
        let top = project_tmp("m022-npm");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_npm(&dist, &npm_tgz).expect("install npm");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        let mut s = Session::start(&opts).expect("session");
        for n in [NPM_EXE_NAME, NPX_EXE_NAME] {
            let l = npm_bin_dir(&dist).join(n);
            assert_eq!(std::fs::read(&l).unwrap(), std::fs::read(&bin).unwrap(), "{n} is a copy of the exe");
        }
        let get = |k: &str| crate::env_block::env_value(&s.env_block, k);
        let path = get("PATH").unwrap();
        let x = s.drive_root.clone();
        assert!(path.to_ascii_lowercase().contains(&npm_bin_dir(&dist).to_string_lossy().to_ascii_lowercase()), "{path}");
        assert!(path.ends_with(&global_prefix(&x)), "{path}");
        assert_eq!(get("npm_config_cache").as_deref(), Some(format!(r"{}\cache", drive_npm_root(&x)).as_str()));
        assert!(get("NODE_OPTIONS").is_none(), "no session NODE_OPTIONS");

        let ws = dist.join("workspace");
        std::fs::write(ws.join("npmchk.ps1"), NPM_PS).unwrap();
        std::fs::write(ws.join("npmchk.js"), NPM_JS).unwrap();
        std::fs::write(ws.join("npmchk.py"), NPM_PY).unwrap();
        let (pc, po) = s
            .run_command(Path::new(PS), &crate::join_win32_args(&["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", &format!("{x}npmchk.ps1"), &x]), 900)
            .expect("powershell run");
        println!("powershell exit {pc}\n{po}");
        let node_exe = dist.join("tools").join("node").join("node.exe");
        let (nc, no) = s.run_command(&node_exe, &crate::join_win32_args(&["node.exe", &format!("{x}npmchk.js")]), 300).expect("node run");
        println!("node exit {nc}\n{no}");
        let py = dist.join("tools").join("python").join("python.exe");
        let (yc, yo) = s.run_command(&py, &crate::join_win32_args(&["python.exe", &format!("{x}npmchk.py")]), 300).expect("python run");
        println!("python exit {yc}\n{yo}");
        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(s);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(pc, 0, "{po}");
        assert!(po.contains("BAD=0") && !po.contains("CHK FAIL"), "{po}");
        assert_eq!(nc, 0, "{no}");
        assert!(!no.contains("CHK FAIL") && no.matches("CHK PASS").count() == 3, "{no}");
        assert_eq!(yc, 0, "{yo}");
        assert!(yo.contains("BAD=0") && !yo.contains("CHK FAIL"), "{yo}");
    }}
