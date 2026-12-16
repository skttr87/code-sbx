//! Node fallback for sandboxes that cannot open the NUL device.
//!
//! On some Windows installs the NUL device has no ACE for AppContainers, so inside the (LPAC) sandbox opening
//! `\\.\NUL` fails, and libuv (which opens NUL for every `stdio: 'ignore'`) makes node's `child_process` throw
//! EPERM. `assets\nul-fallback.js` is a node preload (`--require` in NODE_OPTIONS) that swaps such stdio
//! entries for pipes when NUL cannot be opened. This module ships the script into `tools\` (read and execute
//! only for the sandbox), builds the NODE_OPTIONS value, and carries the launch probe's NUL result to
//! `security.log` and the report. The NUL result is information only; it never blocks a launch.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The preload script (embedded; written to `tools\nul-fallback\` at every launch).
pub const SCRIPT: &str = include_str!("../assets/nul-fallback.js");
const DIR_NAME: &str = "nul-fallback";
const FILE_NAME: &str = "nul-fallback.js";
/// Prefix of the probe's NUL line (its own line; the strict result parser never sees it).
pub const PROBE_PREFIX: &str = "CODESBX_NUL v1";
/// The two `security.log` lines (after the time stamp); the report looks for [`LOG_MARK`].
pub const LOG_MARK: &str = "NUL device:";
pub const LINE_OPEN: &str = "NUL device: accessible";
pub const LINE_CLOSED: &str = "NUL device: not accessible to the sandbox (node ignore-stdio fallback active)";

pub fn script_path(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join(DIR_NAME).join(FILE_NAME)
}

/// Write the script unless the file already holds exactly [`SCRIPT`]; then read it back.
pub fn stage(dist_root: &Path) -> Result<(), String> {
    let p = script_path(dist_root);
    if std::fs::read(&p).is_ok_and(|b| b == SCRIPT.as_bytes()) {
        return Ok(());
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("create `{}` failed: {e}", d.display()))?;
    }
    std::fs::write(&p, SCRIPT).map_err(|e| format!("write `{}` failed: {e}", p.display()))?;
    if std::fs::read(&p).map_err(|e| format!("read back `{}`: {e}", p.display()))? != SCRIPT.as_bytes() {
        return Err(format!("`{}` does not hold the expected bytes", p.display()));
    }
    Ok(())
}

/// NODE_OPTIONS for the sandbox's node: the base flags plus `--require "<script>"`. Node reads backslash as an
/// escape inside the quotes, so the path is written with forward slashes (also fine for spaces in it).
pub fn node_options(base: &str, dist_root: &Path) -> String {
    let p = script_path(dist_root).to_string_lossy().replace('\\', "/");
    format!("{base} --require \"{p}\"")
}

static NUL_OPEN: OnceLock<bool> = OnceLock::new();

/// Remember what the in-sandbox probe found (first answer wins).
pub fn record(accessible: bool) {
    let _ = NUL_OPEN.set(accessible);
}

/// The `security.log` line of this launch's probe result (None when the probe did not report).
pub fn log_line() -> Option<&'static str> {
    NUL_OPEN.get().map(|ok| if *ok { LINE_OPEN } else { LINE_CLOSED })
}

/// The probe's line: `CODESBX_NUL v1 accessible=1` or `accessible=0`.
pub fn probe_line(accessible: bool) -> String {
    format!("{PROBE_PREFIX} accessible={}", u8::from(accessible))
}

/// Read the probe's NUL line out of its output (None when absent or malformed).
pub fn parse_probe_line(out: &str) -> Option<bool> {
    let l = out.lines().map(str::trim).find(|l| l.starts_with(PROBE_PREFIX))?;
    match l[PROBE_PREFIX.len()..].trim() {
        "accessible=1" => Some(true),
        "accessible=0" => Some(false),
        _ => None,
    }
}

/// Can this process open the NUL device for reading and writing? (Run by the probe inside the sandbox.)
pub fn nul_accessible() -> bool {
    std::fs::OpenOptions::new().read(true).write(true).open(r"\\.\NUL").is_ok()
}

/// The last NUL line of a `security.log` text, without its time stamp (for the report).
pub fn last_log_line(log: &str) -> Option<String> {
    log.lines().rev().find_map(|l| l.find(LOG_MARK).map(|i| l[i..].trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_options_quotes_the_script_with_forward_slashes() {
        let o = node_options("--preserve-symlinks --preserve-symlinks-main", Path::new(r"C:\Program Files\code sbx"));
        assert_eq!(
            o,
            "--preserve-symlinks --preserve-symlinks-main --require \"C:/Program Files/code sbx/tools/nul-fallback/nul-fallback.js\""
        );
    }

    #[test]
    fn script_is_staged_checked_and_replaced_when_changed() {
        let d = std::env::temp_dir().join(format!("codesbx-nulfb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        stage(&d).unwrap();
        let p = script_path(&d);
        assert_eq!(std::fs::read(&p).unwrap(), SCRIPT.as_bytes());
        std::fs::write(&p, "tampered").unwrap();
        stage(&d).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), SCRIPT.as_bytes());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn probe_line_round_trips_and_garbage_is_none() {
        for ok in [true, false] {
            assert_eq!(parse_probe_line(&format!("x\n{}\ny", probe_line(ok))), Some(ok));
        }
        assert_eq!(parse_probe_line("CODESBX_NUL v1 accessible=2"), None);
        assert_eq!(parse_probe_line("CODESBX_PROBE v3"), None);
        assert!(!PROBE_PREFIX.starts_with(crate::launch_check::PROBE_PREFIX));
    }

    /// Test script: the child ends with the exit code it was given once its stdin reaches EOF.
    const HOST_JS: &str = r#"
const cp = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const kid = "process.stdin.on('end',()=>process.exit(+process.argv[1]));process.stdin.resume();";
const args = (n) => ['-e', kid, String(n)];
const out = { patched: cp.ChildProcess.prototype.spawn.name === 'codesbxSpawn', syncPatched: process.binding('spawn_sync').spawn.name === 'codesbxSpawnSync' };
const run = (stdio, n) => new Promise((res) => {
  const c = cp.spawn(process.execPath, args(n), { stdio });
  if (c.stdin) c.stdin.end(); // a real pipe: the caller closes it
  const r = { stdin: c.stdin === null, stdout: c.stdout === null, stderr: c.stderr === null, stdio: c.stdio.map((s) => s === null) };
  c.on('close', (code) => { r.code = code; res(r); });
});
(async () => {
  out.a1 = await run('ignore', 9);
  out.a2 = await run(['ignore', 'pipe', 'pipe'], 8);
  out.a3 = await run(['pipe', 'inherit', 'ignore'], 7).catch((e) => String(e));
  const s1 = cp.spawnSync(process.execPath, args(6), { stdio: 'ignore' });
  out.s1 = { status: s1.status, stdout: s1.stdout, stderr: s1.stderr };
  const s2 = cp.spawnSync(process.execPath, ['-e', 'process.stdout.write("hi");process.stdin.resume();process.stdin.on("end",()=>{})'], { stdio: ['ignore', 'pipe', 'ignore'] });
  out.s2 = { status: s2.status, stdout: String(s2.stdout), stderr: s2.stderr };
  out.e1 = cp.execFileSync(process.execPath, args(0), { stdio: 'ignore' });
  try { cp.execSync('"' + process.execPath + '" -e "process.exit(3)"', { stdio: 'ignore' }); out.e2 = 'no throw'; } catch (e) { out.e2 = e.status; }
  // a: 5 MiB of ignored stderr with a small maxBuffer does not fail the spawn
  const ca = cp.spawnSync(process.execPath, ['-e', 'const b=Buffer.alloc(65536,65);for(let i=0;i<80;i++)process.stderr.write(b);process.stdout.write("ok")'], { stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 65536 });
  out.ca = { status: ca.status, error: ca.error ? String(ca.error.code) : null, stdout: String(ca.stdout) };
  // b: 20 MiB of ignored output does not grow the parent
  const big = 'for(let i=0;i<20;i++)process.stdout.write(Buffer.alloc(1048576,65))';
  const rss0 = process.memoryUsage().rss;
  const cb1 = cp.spawnSync(process.execPath, ['-e', big], { stdio: 'ignore' });
  let cb2 = 'ok';
  try { cp.execSync('"' + process.execPath + '" -e "' + big + '"', { stdio: 'ignore' }); } catch (e) { cb2 = 'threw ' + e.status; }
  out.cb = { status: cb1.status, exec: cb2, small: (process.memoryUsage().rss - rss0) < 10 * 1048576 };
  // c: a detached child with ignored stdio outlives the parent and keeps writing
  const marker = path.join(os.tmpdir(), 'codesbx-nulfb-marker-' + process.pid);
  try { fs.unlinkSync(marker); } catch (e) {}
  const dk = 'let n=0;const t=setInterval(()=>{process.stdout.write("x\\n");if(++n>=20){clearInterval(t);require("fs").writeFileSync(process.argv[1],"done")}},100);';
  const dc = cp.spawn(process.execPath, ['-e', dk, marker], { detached: true, stdio: 'ignore' });
  dc.unref();
  out.marker = marker;
  out.pid = process.pid;
  // d: ignore at fd 3 and above
  out.d = await run(['ignore', 'ignore', 'ignore', 'ignore'], 5);
  // f: the caller's options and stdio array are not touched
  const arr = ['ignore', 'pipe', 'ignore', 'ignore'];
  const opts = { stdio: arr };
  const before = JSON.stringify(opts);
  out.f = await new Promise((res) => {
    const c = cp.spawn(process.execPath, args(4), opts);
    c.stdout.resume();
    c.on('close', (code) => res({ code, same: JSON.stringify(opts) === before && opts.stdio === arr && arr.length === 4 && arr[1] === 'pipe' }));
  });
  console.log('RESULT ' + JSON.stringify(out));
})();
"#;

    fn host_node() -> Option<PathBuf> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut c: Vec<PathBuf> = std::env::var_os("CODESBX_TEST_NODE").map(PathBuf::from).into_iter().collect();
        c.push(root.join("dist").join("tools").join("node").join("node.exe"));
        c.push(root.join(".tmp").join("m014-perf").join("dist").join("code-sbx").join("tools").join("node").join("node.exe"));
        c.push(root.join(".tmp").join("m009-accept").join("tools").join("node").join("node.exe"));
        c.into_iter().find(|p| p.is_file())
    }

    fn run_host_js(node: &Path, force: bool, script: &Path) -> (std::time::Duration, String) {
        let pre = std::env::temp_dir().join(format!("codesbx-nulfb-pre-{}.js", std::process::id()));
        std::fs::write(&pre, SCRIPT).unwrap();
        let mut cmd = std::process::Command::new(node);
        cmd.arg("--require").arg(&pre).arg(script).env_remove("CODESBX_NUL_FALLBACK");
        if force {
            cmd.env("CODESBX_NUL_FALLBACK", "force");
        }
        let t = std::time::Instant::now();
        let out = cmd.output().expect("run node");
        let _ = std::fs::remove_file(&pre);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "node failed: {text} {}", String::from_utf8_lossy(&out.stderr));
        (t.elapsed(), text)
    }

    #[test]
    #[ignore = "host: runs our node.exe (dist\\tools\\node, a test copy, or CODESBX_TEST_NODE)"]
    fn host_node_fallback_covers_async_and_sync_spawns_with_ignored_stdio() {
        let node = host_node().expect("no node.exe found (set CODESBX_TEST_NODE)");
        let script = std::env::temp_dir().join(format!("codesbx-nulfb-test-{}.js", std::process::id()));
        std::fs::write(&script, HOST_JS).unwrap();
        // forced fallback: patched, ignored stdio shows null, the exit code passes through, stdin sees EOF
        let (took, text) = run_host_js(&node, true, &script);
        let line = text.lines().find(|l| l.starts_with("RESULT ")).expect("RESULT line");
        let s = line.to_string();
        assert!(took < std::time::Duration::from_secs(20), "parent hung: {took:?}");
        for needle in [
            r#""patched":true"#,
            r#""syncPatched":true"#,
            r#""a1":{"stdin":true,"stdout":true,"stderr":true,"stdio":[true,true,true],"code":9}"#,
            r#""a2":{"stdin":true,"stdout":false,"stderr":false,"stdio":[true,false,false],"code":8}"#,
            r#""s1":{"status":6,"stdout":null,"stderr":null}"#,
            r#""s2":{"status":0,"stdout":"hi","stderr":null}"#,
            r#""e1":null"#,
            r#""e2":3"#,
            r#""ca":{"status":0,"error":null,"stdout":"ok"}"#,
            r#""cb":{"status":0,"exec":"ok","small":true}"#,
            r#""d":{"stdin":true,"stdout":true,"stderr":true,"stdio":[true,true,true,true],"code":5}"#,
            r#""f":{"code":4,"same":true}"#,
        ] {
            assert!(s.contains(needle), "missing {needle} in {s}");
        }
        // c: the detached child (stdout ignored) outlived the parent and wrote its marker
        let v = |key: &str| {
            let i = s.find(&format!("\"{key}\":")).unwrap() + key.len() + 3;
            s[i..].trim_start_matches('"').split(['"', ',', '}']).next().unwrap().replace("\\\\", "\\")
        };
        let marker = PathBuf::from(v("marker"));
        let pid = v("pid");
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(marker.is_file(), "detached child did not finish (EPIPE?): {s}");
        let _ = std::fs::remove_file(&marker);
        // e: no sink files of that parent are left (children are done)
        let prefix = format!("codesbx-sink-{pid}-");
        let left: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .collect();
        assert!(left.is_empty(), "sink files left: {left:?}");
        // not forced (NUL opens on this host): nothing patched
        let (_, text) = run_host_js(&node, false, &script);
        if nul_accessible() {
            assert!(text.contains(r#""patched":false"#) && text.contains(r#""syncPatched":false"#), "{text}");
        }
        let _ = std::fs::remove_file(&script);
    }

    #[test]
    fn report_takes_the_last_nul_line_without_the_time_stamp() {
        let log = format!("2026-12-15 10:00:00 {LINE_OPEN}\n2026-12-15 10:05:00 other\n2026-12-15 11:00:00 {LINE_CLOSED}\nlater\n");
        assert_eq!(last_log_line(&log).as_deref(), Some(LINE_CLOSED));
        assert_eq!(last_log_line("nothing here"), None);
    }
}
