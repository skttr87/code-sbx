pub mod acl;
pub mod agent_env;
pub mod appcontainer;
pub mod boundary;
#[cfg(test)]
mod bench_host_tests;
pub mod bridge;
pub mod cleanup;
pub mod clipboard;
pub mod cmdshim;
pub mod gitshim;
pub mod npmshim;
pub mod config;
pub mod desktop;
pub mod dialog;
pub mod diagnose;
pub mod desktop_sweeper;
pub mod download;
pub mod fsa;
pub mod drive;
pub mod env_block;
#[cfg(test)]
mod env_host_tests;
pub mod host;
pub mod install_loc;
pub mod ide_selftest;
pub mod ide_server;
pub mod isolation;
pub mod job;
pub mod jsonc;
pub mod lastfolder;
pub mod launch_check;
pub mod launch_par;
pub mod launch_timing;
pub mod link;
pub mod logout;
pub mod logs;
pub mod mcp_seed;
pub mod mcp_shell;
pub mod minijson;
pub mod netbroker;
pub mod netcheck;
pub mod netguard;
pub mod netmode;
#[cfg(test)]
mod llamacpp_host_tests;
#[cfg(test)]
mod net_tests;
pub mod netproxy;
pub mod netutil;
pub mod nul_fallback;
pub mod nulmap;
#[cfg(test)]
mod nulmap_host_tests;
pub mod offender;
pub mod open;
pub mod probe;
pub mod pylauncher;
pub mod reh_patch;
pub mod relay;
#[cfg(test)]
mod s40_tests;
#[cfg(test)]
mod r1_tests;
#[cfg(test)]
mod s41_tests;
#[cfg(test)]
mod s42_tests;
#[cfg(test)]
mod s43_tests;
pub mod report;
pub mod safefs;
pub mod seed;
pub mod selftest;
pub mod session;
pub mod setup;
pub mod shim;
pub mod quiet;
pub mod startscreen;
pub mod token;
pub mod theme;
pub mod tunnel;
pub mod update;
pub mod warn;
pub mod watcher;
pub mod window;
pub mod window_rules;
pub mod workspace;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FormatMessageW, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DISCLAIMER_LINE: &str = "Best-effort user-mode sandbox. Not a virtual machine. Provided as is, without warranty. You are responsible for your data and backups.";

/// Convert a Rust `&str` into a null-terminated UTF-16 (`Vec<u16>`) buffer for Win32 APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Convert a UTF-16 slice (stopping at the first NUL if present) into a `String`.
pub fn from_wide(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

/// Format a Win32 error code using `FormatMessageW`, falling back to hex/decimal.
pub fn format_win32_error(code: u32) -> String {
    let mut buf = [0u16; 512];
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null(),
        )
    };
    if len == 0 {
        return format!("Win32 error 0x{code:08X} ({code})");
    }
    let msg = String::from_utf16_lossy(&buf[..len as usize]);
    format!("{} (0x{code:08X})", msg.trim())
}

/// The System32 folder from GetSystemDirectoryW (never from the environment or a PATH search).
pub fn system32_dir() -> std::path::PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        std::path::PathBuf::from(r"C:\Windows\System32")
    } else {
        std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]))
    }
}

/// `<System32>\WindowsPowerShell\v1.0\powershell.exe` by full path (H4: no bare-name search that
/// would look in the exe's folder first).
pub fn system_powershell() -> std::path::PathBuf {
    system32_dir().join("WindowsPowerShell").join("v1.0").join("powershell.exe")
}

/// Return the formatted last Win32 error (`GetLastError`).
pub fn last_win32_error() -> String {
    let code = unsafe { GetLastError() };
    format_win32_error(code)
}

/// RAII wrapper for a Win32 `HANDLE` that closes it on drop.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel object HANDLEs (processes, jobs, pipes, files) are process-wide
// kernel table indices safe to transfer across and reference from multiple threads.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Wrap a raw `HANDLE`. Returns `None` if the handle is null or `INVALID_HANDLE_VALUE`.
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    /// Release ownership without closing the handle.
    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Quote a single argument according to Win32 `CommandLineToArgvW` parsing rules.
pub fn quote_win32_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'));
    if !needs_quotes {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Strip Windows `\\?\` verbatim prefix for standard DOS drive paths (`< 248` chars)
/// so tools like `cmd.exe` and VSCodium do not treat local directories as UNC paths.
pub fn strip_verbatim_prefix(path: &std::path::Path) -> std::path::PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if !rest.starts_with(r"UNC\") && !rest.starts_with(r"unc\") && rest.len() < 248 {
            return std::path::PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Join multiple arguments into a `CommandLineToArgvW`-safe command line string.
pub fn join_win32_args(args: &[&str]) -> String {
    args.iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// F11: the hidden subcommands that legitimately run inside the sandbox from a staged copy (the probe copy
/// `tools\code-sbx-probe.exe`): the isolation probe and its OLE clipboard child, the loopback relay, the `sbx-shell` MCP
/// server, and (M012 Step 1A) the network proxy and its launch check.
/// The link helpers (`tools\link\code-sbx-open.exe`, `rundll32.exe`) dispatch by file name before any
/// subcommand is looked at. There are no other in-sandbox subcommands.
pub const IN_SANDBOX_SUBCOMMANDS: [&str; 6] = [
    probe::PROBE_ARG,
    probe::PROBE_OLE_ARG,
    relay::RELAY_ARG,
    mcp_shell::MCP_SHELL_ARG,
    netproxy::NETPROXY_ARG,
    netcheck::NETCHECK_ARG,
];

/// Whether `exe` is a staged copy: its file name is not `code-sbx.exe`, it sits in a `tools`, `tools\link` or
/// `tools\cmdshim`, `tools\gitshim` or `tools\npm-bin` folder, and the folder above `tools` is a dist that also holds the root `code-sbx.exe`. So a user who
/// unpacks `code-sbx.exe` into `C:\tools\` (same name, no root exe next to `tools`) is never refused.
pub fn is_staged_copy(exe: &std::path::Path) -> bool {
    let name = |p: Option<&std::path::Path>| {
        p.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
    };
    if name(Some(exe)) == ROOT_EXE_NAME {
        return false;
    }
    let parent = exe.parent();
    let tools = match name(parent).as_str() {
        "tools" => parent,
        "link" | "cmdshim" | "gitshim" | "npm-bin" => parent.and_then(|p| p.parent()).filter(|t| name(Some(t)) == "tools"),
        _ => None,
    };
    tools.and_then(|t| t.parent()).is_some_and(|dist| dist.join(ROOT_EXE_NAME).is_file())
}

const ROOT_EXE_NAME: &str = "code-sbx.exe";

/// F11: a staged copy runs only the in-sandbox subcommands; `Some(message)` = refuse (exit non-zero).
pub fn staged_copy_refusal(exe: &std::path::Path, first_arg: Option<&str>) -> Option<String> {
    if !is_staged_copy(exe) || first_arg.is_some_and(|a| IN_SANDBOX_SUBCOMMANDS.contains(&a)) {
        return None;
    }
    Some(
        "code-sbx: this is a staged helper copy inside dist\\tools and runs only the sandbox's internal subcommands. \
         Start code-sbx.exe from the dist folder instead."
            .to_string(),
    )
}

/// Text from a file the sandbox can influence, made safe for the host console: control characters (C0 except
/// tab, DEL, C1 including ESC) and the bidi overrides U+202A–U+202E and U+2066–U+2069 become `?`.
pub fn console_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            let u = c as u32;
            let bad = (c.is_control() && c != '\t') || (0x202A..=0x202E).contains(&u) || (0x2066..=0x2069).contains(&u);
            if bad { '?' } else { c }
        })
        .collect()
}

/// Whether two files have the same size and the same bytes.
fn same_content(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::io::Read;
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else { return false };
    if ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else { return false };
    let (mut ba, mut bb) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    let mut left = ma.len();
    while left > 0 {
        let n = left.min(ba.len() as u64) as usize;
        if fa.read_exact(&mut ba[..n]).is_err() || fb.read_exact(&mut bb[..n]).is_err() || ba[..n] != bb[..n] {
            return false;
        }
        left -= n as u64;
    }
    true
}

/// Make `dst` a copy of `src` (staged helper exes). A destination with the same size and the same bytes is left
/// alone; otherwise the copy goes to `<dst>.tmp` and is renamed over `dst`, so a reader never sees a half file.
/// Returns whether `dst` was replaced.
pub fn stage_copy(src: &std::path::Path, dst: &std::path::Path) -> Result<bool, String> {
    if same_content(src, dst) {
        return Ok(false);
    }
    let mut tmp_name = dst.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    tmp_name.push(".tmp");
    let tmp = dst.with_file_name(tmp_name);
    let err = |e: std::io::Error| format!("copy {} -> {}: {e}", src.display(), dst.display());
    std::fs::copy(src, &tmp).map_err(err)?;
    if let Err(e) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(e));
    }
    Ok(true)
}

/// Process-wide lock for lib tests that create, use or delete the `CodeSbx.Cmd` profile.
#[cfg(test)]
pub(crate) fn profile_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_safe_replaces_control_and_bidi_characters() {
        assert_eq!(console_safe("a\tb c"), "a\tb c");
        assert_eq!(console_safe("x\x1b[2Jy\x07\r\n\x7f"), "x?[2Jy????");
        assert_eq!(console_safe("p\u{85}q\u{9b}r"), "p?q?r");
        assert_eq!(console_safe("\u{202A}\u{202E}\u{2066}\u{2069}ok\u{2067}"), "????ok?");
        assert_eq!(console_safe("ünï ✓ \u{2028}"), "ünï ✓ \u{2028}");
    }

    #[test]
    fn stage_copy_replaces_same_size_different_bytes_and_skips_identical() {
        let d = std::env::current_dir().unwrap().join(".tmp").join(format!("stage-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (src, dst) = (d.join("src.exe"), d.join("dst.exe"));
        std::fs::write(&src, b"abcdef").unwrap();
        assert!(stage_copy(&src, &dst).unwrap(), "missing: copied");
        assert!(!stage_copy(&src, &dst).unwrap(), "identical: skipped");
        // same size, newer destination time, other bytes (a rollback to an older exe of the same size)
        std::fs::write(&dst, b"abcdeX").unwrap();
        assert!(stage_copy(&src, &dst).unwrap());
        assert_eq!(std::fs::read(&dst).unwrap(), b"abcdef");
        assert!(!d.join("dst.exe.tmp").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wide_round_trip() {
        let w = to_wide("code-sbx • Ihsan");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(from_wide(&w), "code-sbx • Ihsan");
    }

    #[test]
    fn a_staged_copy_refuses_everything_except_the_in_sandbox_subcommands() {
        let top = std::env::current_dir().unwrap().join(".tmp").join(format!("staged-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let dist = top.join("dist");
        std::fs::create_dir_all(dist.join("tools").join("link")).unwrap();
        std::fs::create_dir_all(dist.join("tools").join("node")).unwrap();
        std::fs::write(dist.join("code-sbx.exe"), b"x").unwrap();
        // a user's own unpack of code-sbx.exe into a folder called tools (no root exe above it)
        let lone = top.join("C-tools");
        std::fs::create_dir_all(lone.join("tools").join("link")).unwrap();
        let probe_p = dist.join("tools").join("code-sbx-probe.exe");
        let link_p = dist.join("tools").join("link").join("rundll32.exe");
        let main_p = dist.join("code-sbx.exe");
        let (probe, link, main) = (probe_p.as_path(), link_p.as_path(), main_p.as_path());
        let named_root_in_tools = dist.join("tools").join("code-sbx.exe");
        assert!(!is_staged_copy(&named_root_in_tools), "the file name code-sbx.exe is never a staged copy");
        assert!(!is_staged_copy(&dist.join("tools").join("link").join("CODE-SBX.EXE")));
        assert!(!is_staged_copy(&lone.join("tools").join("code-sbx.exe")));
        assert!(!is_staged_copy(&lone.join("tools").join("link").join("code-sbx.exe")));
        // another name in a tools folder WITHOUT a root code-sbx.exe above it is not a staged copy either
        assert!(!is_staged_copy(&lone.join("tools").join("code-sbx-probe.exe")));
        let shim_p = dist.join("tools").join("cmdshim").join("cmd.exe");
        let npm_p = dist.join("tools").join("npm-bin").join("npm.exe");
        let git_p = dist.join("tools").join("gitshim").join("git.exe");
        for exe in [probe, link, shim_p.as_path(), npm_p.as_path(), git_p.as_path()] {
            assert!(is_staged_copy(exe), "{exe:?}");
            for arg in ["__probe", "__probe-ole", "__relay", "__mcp-shell"] {
                assert_eq!(staged_copy_refusal(exe, Some(arg)), None, "{exe:?} {arg}");
            }
            for arg in [None, Some("open"), Some("shell"), Some("setup"), Some("logout"), Some("cleanup-host"), Some("self-test"), Some("about"), Some("--help")] {
                assert!(staged_copy_refusal(exe, arg).is_some(), "{exe:?} {arg:?} must be refused");
            }
        }
        assert!(!is_staged_copy(main) && !is_staged_copy(&dist.join("tools").join("node").join("node.exe")) && !is_staged_copy(&top.join("x").join("link").join("a.exe")));
        for arg in [None, Some("open"), Some("shell"), Some("setup")] {
            assert_eq!(staged_copy_refusal(main, arg), None);
            // a user's code-sbx.exe in C:\tools\ runs everything
            assert_eq!(staged_copy_refusal(&lone.join("tools").join("code-sbx.exe"), arg), None);
        }
        assert_eq!(IN_SANDBOX_SUBCOMMANDS, ["__probe", "__probe-ole", "__relay", "__mcp-shell", "__netproxy", "__netcheck"]);
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn owned_handle_rejects_invalid() {
        assert!(OwnedHandle::from_raw(std::ptr::null_mut()).is_none());
        assert!(OwnedHandle::from_raw(INVALID_HANDLE_VALUE).is_none());
    }

    #[test]
    fn quote_win32_arg_cases() {
        assert_eq!(quote_win32_arg("plain"), "plain");
        assert_eq!(quote_win32_arg(""), "\"\"");
        assert_eq!(quote_win32_arg("two words"), "\"two words\"");
        assert_eq!(quote_win32_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_win32_arg(r#"C:\path\"#), r#"C:\path\"#);
        assert_eq!(quote_win32_arg(r#"C:\path with space\"#), r#""C:\path with space\\""#);
        assert_eq!(quote_win32_arg(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn join_win32_args_formats_cmdline() {
        let cmd = join_win32_args(&["tool.exe", "-c", r#"echo "hi there""#]);
        assert_eq!(cmd, r#"tool.exe -c "echo \"hi there\"""#);
    }

    #[test]
    fn strip_verbatim_prefix_cleans_dos_paths() {
        use std::path::Path;
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\Ihsan\code-sbx\workspace")),
            Path::new(r"C:\Users\Ihsan\code-sbx\workspace")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share")),
            Path::new(r"\\?\UNC\server\share")
        );
    }
}
