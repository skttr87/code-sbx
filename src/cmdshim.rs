//! `cmd` shim (M010 Step 8, spike S32).
//!
//! Inside the sandbox `cmd.exe` ends with 0xC0000005 when it applies a redirection of fd 0-2 and its parent passed
//! a CRT file-descriptor block (`STARTUPINFO.lpReserved2`, as Node/libuv and MSVC `_spawn` do) whose fd 1 entry is
//! FOPEN on a non-pipe handle (knowledge.md §1). The shim breaks that chain without touching cmd.exe:
//! `tools\cmdshim\cmd.exe` is a copy of code-sbx.exe (sandbox read/execute only, never writable by the sandbox)
//! that dispatches on its file name. The sandbox PATH puts `tools\cmdshim` first and `COMSPEC` points at it, so
//! libuv's PATH search for a bare `cmd.exe`, Node's `exec`/`shell: true` and Python's `shell=True` reach it.
//!
//! It re-spawns `<GetSystemDirectoryW>\cmd.exe` (exact path, no PATH lookup) with the raw command-line tail after
//! token 0 (verbatim), the three std handles taken from the inherited CRT block (else GetStdHandle) passed with
//! STARTF_USESTDHANDLES and NO CRT block, the same environment, cwd, console and process group, then waits and
//! exits with the exact 32-bit exit code. Ctrl+C/Ctrl+Break are ignored by the shim itself (a handler function,
//! which is not inherited) so the real cmd decides what to do with them. Nested `cmd` calls go through the shim
//! again (idempotent). Switch: `sandbox.toml [compat] cmd_shim` (default true).

use std::path::{Path, PathBuf};

/// Folder below `tools\` (inherits the sandbox RX grant of `tools\`).
pub const CMDSHIM_DIR: &str = "cmdshim";
pub const CMD_EXE_NAME: &str = "cmd.exe";

/// lowio flag bits of the CRT block (`_osfile`)
pub const FOPEN: u8 = 0x01;

/// `<dist>\tools\cmdshim`
pub fn cmdshim_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join(CMDSHIM_DIR)
}

/// `<dist>\tools\cmdshim\cmd.exe` (the sandbox `COMSPEC` while the shim is on)
pub fn cmdshim_exe(dist_root: &Path) -> PathBuf {
    cmdshim_dir(dist_root).join(CMD_EXE_NAME)
}

/// Copy `src` to `<dist>\tools\cmdshim\cmd.exe` (skipped when the bytes match, see `stage_copy`).
pub fn stage_cmd_shim(dist_root: &Path, src: &Path) -> Result<PathBuf, String> {
    let dir = cmdshim_dir(dist_root);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let dst = dir.join(CMD_EXE_NAME);
    crate::stage_copy(src, &dst)?;
    Ok(dst)
}

fn is_ws(c: u16) -> bool {
    c == u16::from(b' ') || c == u16::from(b'\t')
}

fn ends_with_ci(s: &[u16], suffix: &str) -> bool {
    let suf: Vec<u16> = suffix.encode_utf16().collect();
    s.len() >= suf.len()
        && s[s.len() - suf.len()..].iter().zip(&suf).all(|(a, b)| {
            let lower = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
            lower(*a) == lower(*b)
        })
}

/// The command line after token 0, verbatim (its leading whitespace kept). Token 0: leading blanks skipped; a quoted
/// token ends at the next `"` (what follows it belongs to the tail, `"cmd"/c` -> `/c`); an unquoted token ends at
/// the first blank, or at its first `/` when the text before that `/` ends with `cmd` or `cmd.exe` (`cmd/c echo`,
/// `C:\x\cmd.exe/c`), so forward-slash paths such as `C:/Windows/System32/cmd.exe` stay whole.
pub fn cmd_tail(line: &[u16]) -> &[u16] {
    let start = line.iter().position(|c| !is_ws(*c)).unwrap_or(line.len());
    let s = &line[start..];
    let quote = u16::from(b'"');
    let end = if s.first() == Some(&quote) {
        s[1..].iter().position(|c| *c == quote).map_or(s.len(), |i| i + 2)
    } else {
        let tok_end = s.iter().position(|c| is_ws(*c)).unwrap_or(s.len());
        let tok = &s[..tok_end];
        match tok.iter().position(|c| *c == u16::from(b'/')) {
            Some(i) if ends_with_ci(&tok[..i], "cmd") || ends_with_ci(&tok[..i], "cmd.exe") => i,
            _ => tok_end,
        }
    };
    &s[end..]
}

/// `"<real cmd>"` + the tail (a blank is put in front of a tail that does not start with one; no NUL).
pub fn real_command_line(real_cmd: &[u16], tail: &[u16]) -> Vec<u16> {
    let mut v = Vec::with_capacity(real_cmd.len() + tail.len() + 3);
    v.push(u16::from(b'"'));
    v.extend_from_slice(real_cmd);
    v.push(u16::from(b'"'));
    if tail.first().is_some_and(|c| !is_ws(*c)) {
        v.push(u16::from(b' '));
    }
    v.extend_from_slice(tail);
    v
}

/// Std handles (fd 0, 1, 2) in a CRT block (`int count; u8 flags[count]; HANDLE handles[count]`, unaligned):
/// `Some(handle)` only when the declared count covers the fd, the flag byte and the whole handle lie inside the
/// buffer, FOPEN is set and the handle is not 0, -1 or -2.
pub fn crt_std_handles(buf: &[u8]) -> [Option<usize>; 3] {
    let mut out = [None; 3];
    let Some(head) = buf.get(..4) else { return out };
    let count = i32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if count <= 0 {
        return out;
    }
    let count = count as usize;
    const HSZ: usize = std::mem::size_of::<usize>();
    for (fd, slot) in out.iter_mut().enumerate() {
        if fd >= count {
            break;
        }
        let Some(&flags) = buf.get(4 + fd) else { break };
        let off = 4usize.saturating_add(count).saturating_add(fd.saturating_mul(HSZ));
        let Some(raw) = off.checked_add(HSZ).and_then(|e| buf.get(off..e)) else { continue };
        let mut b = [0u8; HSZ];
        b.copy_from_slice(raw);
        let h = usize::from_le_bytes(b);
        if flags & FOPEN != 0 && h != 0 && h != usize::MAX && h != usize::MAX - 1 {
            *slot = Some(h);
        }
    }
    out
}

/// `<System32>\cmd.exe` from GetSystemDirectoryW (never from the environment).
pub fn system_cmd() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    let dir = if n == 0 || n as usize >= buf.len() {
        PathBuf::from(r"C:\Windows\System32")
    } else {
        PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]))
    };
    dir.join(CMD_EXE_NAME)
}

unsafe extern "system" fn ignore_ctrl_c(kind: u32) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    // Ctrl+C / Ctrl+Break reach the real cmd too (same console and group); the shim just keeps waiting for it.
    // Close/logoff/shutdown keep the default handling.
    i32::from(kind == CTRL_C_EVENT || kind == CTRL_BREAK_EVENT)
}

/// Entry point of the staged `cmd.exe`: returns the real cmd's exit code (as i32; `process::exit` passes the
/// same 32 bits to ExitProcess).
pub fn run_cmd_shim() -> i32 {
    use std::os::windows::ffi::OsStrExt;

    let real = system_cmd();
    let real_w: Vec<u16> = real.as_os_str().encode_wide().collect();
    let raw = raw_command_line();
    let cl = real_command_line(&real_w, cmd_tail(&raw));
    let mut cl = cl;
    cl.push(0);
    let mut app = real_w;
    app.push(0);
    run_passthrough("cmd", &real.display().to_string(), &app, cl)
}

/// The command line of this process (UTF-16, without the terminating NUL).
pub fn raw_command_line() -> Vec<u16> {
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while !p.is_null() && *p.add(n) != 0 {
            n += 1;
        }
        if p.is_null() { Vec::new() } else { std::slice::from_raw_parts(p, n).to_vec() }
    }
}

/// The three std handles this process was started with (inherited CRT block entries first, else `GetStdHandle`),
/// each marked inheritable, plus the show-window startup fields.
pub struct InheritedStd {
    pub std_h: [windows_sys::Win32::Foundation::HANDLE; 3],
    pub flags: u32,
    pub show: u16,
}

/// Collect [`InheritedStd`] (the way the `cmd` shim always did).
pub fn inherited_std() -> InheritedStd {
    use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Threading::{GetStartupInfoW, STARTF_USESHOWWINDOW, STARTUPINFOW};

    let mut mine: STARTUPINFOW = unsafe { std::mem::zeroed() };
    mine.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    unsafe { GetStartupInfoW(&raw mut mine) };
    let block: &[u8] = if mine.cbReserved2 > 0 && !mine.lpReserved2.is_null() {
        unsafe { std::slice::from_raw_parts(mine.lpReserved2, usize::from(mine.cbReserved2)) }
    } else {
        &[]
    };
    let from_block = crt_std_handles(block);
    let ids = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
    let mut std_h: [HANDLE; 3] = [std::ptr::null_mut(); 3];
    for i in 0..3 {
        std_h[i] = match from_block[i] {
            Some(h) => h as HANDLE,
            None => unsafe { GetStdHandle(ids[i]) },
        };
        let h = std_h[i];
        if !h.is_null() && h as isize != -1 {
            // inherited handles already carry the flag; a console handle from GetStdHandle may not
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        }
    }
    InheritedStd { std_h, flags: mine.dwFlags & STARTF_USESHOWWINDOW, show: mine.wShowWindow }
}

/// Start `app` (NUL-terminated path) with `cl` (NUL-terminated command line) the way the `cmd` shim starts the real
/// cmd (std handles from the inherited CRT block, else GetStdHandle, no CRT block for the child, same env, cwd and
/// console), wait, and return its exact exit code. Ctrl+C/Ctrl+Break are ignored by this process itself.
/// `label` and `shown` only appear in the error line when the start fails.
pub fn run_passthrough(label: &str, shown: &str, app: &[u16], cl: Vec<u16>) -> i32 {
    spawn_wait(label, shown, app, cl, &inherited_std(), None, &[])
}

/// [`run_passthrough`] with an optional CRT block for the child (`lpReserved2`) and handles that this process
/// closes right after `CreateProcess` (its own duplicates), whether or not the start worked.
pub fn spawn_wait(
    label: &str,
    shown: &str,
    app: &[u16],
    mut cl: Vec<u16>,
    inh: &InheritedStd,
    block: Option<&[u8]>,
    close_after_start: &[windows_sys::Win32::Foundation::HANDLE],
) -> i32 {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Console::{GetConsoleCP, SetConsoleCtrlHandler};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DETACHED_PROCESS, GetExitCodeProcess, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOW, WaitForSingleObject,
    };

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES | inh.flags;
    si.wShowWindow = inh.show;
    si.hStdInput = inh.std_h[0];
    si.hStdOutput = inh.std_h[1];
    si.hStdError = inh.std_h[2];
    if let Some(b) = block {
        si.cbReserved2 = b.len() as u16;
        si.lpReserved2 = b.as_ptr().cast_mut();
    }
    // without a block (cbReserved2 = 0, lpReserved2 = NULL) msvcrt never sees one: the point of the cmd shim

    // no console (a DETACHED parent): keep it that way instead of letting the child open a new console
    let flags = if unsafe { GetConsoleCP() } == 0 { DETACHED_PROCESS } else { 0 };
    unsafe { SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1) };
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cl.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            flags,
            std::ptr::null(),
            std::ptr::null(),
            &raw const si,
            &raw mut pi,
        )
    };
    let err = unsafe { GetLastError() };
    for h in close_after_start {
        unsafe { CloseHandle(*h) };
    }
    if ok == 0 {
        eprintln!("{label} (code-sbx): cannot start {shown}: Windows error {err}");
        return 1;
    }
    unsafe {
        CloseHandle(pi.hThread);
        WaitForSingleObject(pi.hProcess, INFINITE);
    }
    let mut code = 1u32;
    if unsafe { GetExitCodeProcess(pi.hProcess, &raw mut code) } == 0 {
        code = 1;
    }
    unsafe { CloseHandle(pi.hProcess) };
    code as i32
}
#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }
    fn tail(s: &str) -> String {
        String::from_utf16(cmd_tail(&w(s))).unwrap()
    }

    #[test]
    fn tail_after_an_unquoted_or_quoted_token_zero_is_verbatim() {
        assert_eq!(tail("cmd /c echo hi"), " /c echo hi");
        assert_eq!(tail("cmd.exe /d /s /c \"echo hi > X:\\o.txt\""), " /d /s /c \"echo hi > X:\\o.txt\"");
        assert_eq!(tail("  cmd\t  /c   echo   a  "), "\t  /c   echo   a  ");
        assert_eq!(tail(r#""C:\a b\cmd.exe" /c echo x"#), " /c echo x");
        assert_eq!(tail(r#""cmd.exe"/c echo q"#), "/c echo q");
        assert_eq!(tail(r#""D:\x\tools\cmdshim\cmd.exe""#), "");
        assert_eq!(tail(r#""unterminated /c echo"#), "");
        assert_eq!(tail("cmd"), "");
        assert_eq!(tail(""), "");
        assert_eq!(tail("   "), "");
        assert_eq!(tail(r"D:\x\tools\cmdshim\cmd.exe /c exit 3"), " /c exit 3");
    }

    #[test]
    fn tail_splits_cmd_slash_c_without_a_space() {
        assert_eq!(tail("cmd/c echo hi"), "/c echo hi");
        assert_eq!(tail("CMD.EXE/C dir"), "/C dir");
        assert_eq!(tail(r"C:\Windows\System32\cmd.exe/c echo"), "/c echo");
        assert_eq!(tail("Cmd/d/c echo"), "/d/c echo");
        // forward-slash paths are one token; a folder named cmd is not a split point
        assert_eq!(tail("C:/Windows/System32/cmd.exe /c echo"), " /c echo");
        assert_eq!(tail("D:/cmd/cmd.exe /c echo"), " /c echo");
        assert_eq!(tail("cmdx/c echo"), " echo");
    }

    #[test]
    fn tail_keeps_quotes_ampersands_and_unicode() {
        let t = r#"cmd.exe /d /s /c ""chcp.com" 65001 >nul & echo "a & b" > "X:\sp ace\o.txt" 2>&1""#;
        assert_eq!(tail(t), r#" /d /s /c ""chcp.com" 65001 >nul & echo "a & b" > "X:\sp ace\o.txt" 2>&1""#);
        assert_eq!(tail(r#"cmd /s /c ""a" & "b"""#), r#" /s /c ""a" & "b"""#);
        assert_eq!(tail("cmd /c echo ü€ 日本 😀"), " /c echo ü€ 日本 😀");
        // a lone surrogate survives (the tail is UTF-16, not a String)
        let mut raw = w("cmd /c echo ");
        raw.push(0xD800);
        assert_eq!(cmd_tail(&raw).last(), Some(&0xD800));
    }

    #[test]
    fn the_new_command_line_quotes_the_real_path_and_separates_the_tail() {
        let real = w(r"C:\WINDOWS\system32\cmd.exe");
        let s = |t: &str| String::from_utf16(&real_command_line(&real, &w(t))).unwrap();
        assert_eq!(s(" /c echo"), r#""C:\WINDOWS\system32\cmd.exe" /c echo"#);
        assert_eq!(s("/c echo"), r#""C:\WINDOWS\system32\cmd.exe" /c echo"#);
        assert_eq!(s("\t/c"), "\"C:\\WINDOWS\\system32\\cmd.exe\"\t/c");
        assert_eq!(s(""), r#""C:\WINDOWS\system32\cmd.exe""#);
    }

    fn block(flags: &[u8], handles: &[u64]) -> Vec<u8> {
        let mut b = (flags.len() as i32).to_le_bytes().to_vec();
        b.extend_from_slice(flags);
        for h in handles {
            b.extend_from_slice(&h.to_le_bytes());
        }
        b
    }

    #[test]
    fn crt_block_entries_need_fopen_a_real_handle_and_the_bytes() {
        // libuv shapes: ignore = FOPEN|FDEV, file = FOPEN, pipe = FOPEN|FPIPE
        let b = block(&[0x41, 0x01, 0x09], &[0x10, 0x20, 0x30]);
        assert_eq!(crt_std_handles(&b), [Some(0x10), Some(0x20), Some(0x30)]);
        // flags without FOPEN, sentinel handles
        let b = block(&[0x40, 0x01, 0x01], &[0x10, u64::MAX, u64::MAX - 1]);
        assert_eq!(crt_std_handles(&b), [None, None, None]);
        let b = block(&[0x01, 0x01, 0x01], &[0, 0x20, 0]);
        assert_eq!(crt_std_handles(&b), [None, Some(0x20), None]);
        // fewer entries than three; more than three (fd 3+ ignored, offsets follow the declared count)
        assert_eq!(crt_std_handles(&block(&[0x01], &[0x10])), [Some(0x10), None, None]);
        let b = block(&[0x01, 0x01, 0x01, 0x01, 0x01], &[1, 2, 3, 4, 5]);
        assert_eq!(crt_std_handles(&b), [Some(1), Some(2), Some(3)]);
        // count 0 / negative / empty / shorter than the header
        assert_eq!(crt_std_handles(&block(&[], &[])), [None; 3]);
        let mut neg = block(&[0x01], &[0x10]);
        neg[..4].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(crt_std_handles(&neg), [None; 3]);
        assert_eq!(crt_std_handles(&[]), [None; 3]);
        assert_eq!(crt_std_handles(&[3, 0]), [None; 3]);
    }

    #[test]
    fn truncated_or_lying_crt_blocks_are_never_read_past_the_end() {
        let full = block(&[0x01, 0x01, 0x01], &[0x10, 0x20, 0x30]);
        // cut inside the third handle: fd 0 and 1 stay, fd 2 is dropped
        assert_eq!(crt_std_handles(&full[..full.len() - 1]), [Some(0x10), Some(0x20), None]);
        // only the header and flags
        assert_eq!(crt_std_handles(&full[..7]), [None; 3]);
        // a huge declared count: the handle offsets lie outside the buffer
        let mut big = full.clone();
        big[..4].copy_from_slice(&i32::MAX.to_le_bytes());
        assert_eq!(crt_std_handles(&big), [None; 3]);
        let mut big2 = full.clone();
        big2[..4].copy_from_slice(&4000i32.to_le_bytes());
        assert_eq!(crt_std_handles(&big2), [None; 3]);
        // unaligned handles (count 3 -> handles start at offset 7) are read correctly
        let b = block(&[0x01, 0x01, 0x01], &[0x1122_3344_5566_7788, 2, 3]);
        assert_eq!(crt_std_handles(&b)[0], Some(0x1122_3344_5566_7788));
    }

    #[test]
    fn the_shim_lives_in_tools_cmdshim_and_starts_system32_cmd() {
        assert_eq!(cmdshim_exe(Path::new(r"D:\x\dist")), Path::new(r"D:\x\dist\tools\cmdshim\cmd.exe"));
        let real = system_cmd();
        assert!(real.is_file(), "{}", real.display());
        assert!(real.to_string_lossy().to_ascii_lowercase().ends_with(r"\system32\cmd.exe"), "{}", real.display());
    }

    #[test]
    fn staging_copies_once_and_keeps_a_fresh_copy() {
        let top = std::env::current_dir().unwrap().join(".tmp").join(format!("cmdshim-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(&top).unwrap();
        let src = top.join("code-sbx.exe");
        std::fs::write(&src, b"exe-bytes").unwrap();
        let dst = stage_cmd_shim(&top.join("dist"), &src).unwrap();
        assert_eq!(dst, cmdshim_exe(&top.join("dist")));
        assert_eq!(std::fs::read(&dst).unwrap(), b"exe-bytes");
        // a different size is copied again
        std::fs::write(&src, b"exe-bytes-2").unwrap();
        stage_cmd_shim(&top.join("dist"), &src).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"exe-bytes-2");
        let _ = std::fs::remove_dir_all(&top);
    }

    // ------------------------------------------------------------------ host tests

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, PYTHON_ASSET};
    use crate::env_host_tests::{TmpGuard, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    /// Python check run inside the sandbox (argv[1] = the workspace drive root). Prints `CHK PASS|FAIL <name>: ...`,
    /// `INFO ...` for the unshimmed controls and `BAD=<n>` at the end.
    const CMDSHIM_PY: &str = r#####"
import ctypes, os, struct, subprocess, sys, time
from ctypes import wintypes as W
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = W.HANDLE
k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
k.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL, W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
k.CloseHandle.argtypes = [W.HANDLE]
k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
k.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
k.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, W.BOOL]
k.GenerateConsoleCtrlEvent.argtypes = [W.DWORD, W.DWORD]
k.OpenProcess.restype = W.HANDLE
k.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
k.CreateToolhelp32Snapshot.restype = W.HANDLE
k.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
k.Process32FirstW.argtypes = [W.HANDLE, ctypes.c_void_p]
k.Process32NextW.argtypes = [W.HANDLE, ctypes.c_void_p]
class SA(ctypes.Structure):
    _fields_ = [("n", W.DWORD), ("sd", ctypes.c_void_p), ("inh", W.BOOL)]
class SI(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("r", W.LPWSTR), ("d", W.LPWSTR), ("t", W.LPWSTR), ("x", W.DWORD), ("y", W.DWORD), ("xs", W.DWORD), ("ys", W.DWORD),
                ("xc", W.DWORD), ("yc", W.DWORD), ("fa", W.DWORD), ("fl", W.DWORD), ("sw", W.WORD), ("cb2", W.WORD), ("r2", ctypes.c_void_p),
                ("hi", W.HANDLE), ("ho", W.HANDLE), ("he", W.HANDLE)]
class PI(ctypes.Structure):
    _fields_ = [("hp", W.HANDLE), ("ht", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]
class PE(ctypes.Structure):
    _fields_ = [("sz", W.DWORD), ("u", W.DWORD), ("pid", W.DWORD), ("heap", ctypes.c_size_t), ("mod", W.DWORD), ("thr", W.DWORD), ("ppid", W.DWORD), ("pri", ctypes.c_long), ("fl", W.DWORD), ("exe", ctypes.c_wchar * 260)]
sys.stdout.reconfigure(errors="backslashreplace")
X = sys.argv[1]
D = os.path.join(X, "s32"); os.makedirs(D, exist_ok=True)
SHIM = os.environ["COMSPEC"]
REAL = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
bad = 0
def chk(name, ok, detail=""):
    global bad
    if not ok: bad += 1
    print("CHK %s %s: %s" % ("PASS" if ok else "FAIL", name, str(detail).replace("\r", " ").replace("\n", " / ")), flush=True)
def info(name, detail): print("INFO %s: %s" % (name, detail), flush=True)
def fmt(c): return ("0x%08X" % c) if isinstance(c, int) else str(c)
sa = SA(ctypes.sizeof(SA), None, True)
FGR, FGW = 0x120089, 0x120116
FOPEN, FPIPE, FDEV = 0x01, 0x08, 0x40
def nul(acc): return k.CreateFileW("NUL", acc, 3, ctypes.byref(sa), 3, 0, None)
def nul3(): return (nul(FGR), nul(FGW), nul(FGW))
def mkfile(p): return k.CreateFileW(p, 0x40000000, 3, ctypes.byref(sa), 2, 0, None)
def close(*hs):
    for h in hs:
        if h: k.CloseHandle(h)
def read(p):
    try:
        with open(p, "rb") as f: return f.read()
    except OSError as e: return repr(e).encode()
def block(flags, handles):
    b = struct.pack("<i", len(flags)) + bytes(flags) + b"".join(struct.pack("<Q", h or 0) for h in handles)
    return ctypes.create_string_buffer(b, len(b)), len(b)
def spawn(app, cl, std=None, res=None, usestd=True, wait_ms=30000):
    si = SI(); si.cb = ctypes.sizeof(SI); si.fl = (0x100 if usestd else 0) | 0x1; si.sw = 0
    if std: si.hi, si.ho, si.he = std
    keep = None
    if res:
        keep, n = block(*res); si.cb2 = n; si.r2 = ctypes.cast(keep, ctypes.c_void_p)
    pi = PI(); buf = ctypes.create_unicode_buffer(cl)
    if not k.CreateProcessW(app, buf, None, None, True, 0x08000000, None, None, ctypes.byref(si), ctypes.byref(pi)):
        return "CreateProcess error %d" % ctypes.get_last_error()
    r = k.WaitForSingleObject(pi.hp, wait_ms)
    c = W.DWORD(); k.GetExitCodeProcess(pi.hp, ctypes.byref(c))
    close(pi.hp, pi.ht)
    return c.value if r == 0 else "timeout"
def libuv_ignore(h): return ([FOPEN | FDEV] * 3, list(h))

print("python", sys.version.split()[0], "COMSPEC", SHIM, flush=True)
chk("env COMSPEC is the shim", SHIM.lower().endswith("\\tools\\cmdshim\\cmd.exe"), SHIM)
first = os.environ["PATH"].split(";")[0]
chk("PATH starts with the shim folder", first.lower() == os.path.dirname(SHIM).lower(), first)

# A. the crash repros through the shim (control: the same bytes to the real cmd)
def echo_line(o): return 'cmd.exe /d /s /c "echo hi > %s"' % o
for i, (name, mk) in enumerate([("NUL x3, FOPEN|FDEV x3 (libuv ignore)", libuv_ignore), ("NUL x3, FOPEN x3", lambda h: ([FOPEN] * 3, list(h))),
                               ("NUL x3, only fd1 FOPEN", lambda h: ([0, FOPEN, 0], [0, h[1], 0]))]):
    for which, app in (("shim", SHIM), ("real", REAL)):
        o = os.path.join(D, "a%d-%s.txt" % (i, which))
        h = nul3(); rc = spawn(app, echo_line(o), h, mk(h)); close(*h)
        if which == "shim": chk("crash repro via shim: " + name, rc == 0 and read(o).strip() == b"hi", "exit %s file %r" % (fmt(rc), read(o)))
        else: info("control real cmd: " + name, fmt(rc))
f = mkfile(os.path.join(D, "so.txt")); hi, he = nul(FGR), nul(FGW); o = os.path.join(D, "b.txt")
rc = spawn(SHIM, echo_line(o), (hi, f, he), ([FOPEN | FDEV, FOPEN, FOPEN | FDEV], [hi, f, he])); close(f, hi, he)
chk("stdout = a file in the CRT block, redirect", rc == 0 and read(o).strip() == b"hi", "exit %s %r" % (fmt(rc), read(o)))
f = mkfile(os.path.join(D, "only.txt")); hi, he = nul(FGR), nul(FGW)
rc = spawn(SHIM, "cmd.exe /d /c echo only-block", None, ([FOPEN | FDEV, FOPEN, FOPEN | FDEV], [hi, f, he]), usestd=False); close(f, hi, he)
chk("handles only in lpReserved2 reach cmd as its std handles", rc == 0 and read(os.path.join(D, "only.txt")).strip() == b"only-block", "exit %s %r" % (fmt(rc), read(os.path.join(D, "only.txt"))))
h = nul3(); o = os.path.join(D, "c.txt")
rc = spawn(SHIM, echo_line(o), None, libuv_ignore(h), usestd=False); close(*h)
chk("handles only in lpReserved2 + redirect", rc == 0 and read(o).strip() == b"hi", "exit %s %r" % (fmt(rc), read(o)))
h = nul3(); o = os.path.join(D, "d.txt")
rc = spawn(SHIM, "cmd.exe /d /s /c \"echo hi > %s\"" % o, h, ([FOPEN, FOPEN, FOPEN], [2**64 - 1, 0, 2**64 - 2])); close(*h)
chk("sentinel handles in the block fall back to the std handles", rc == 0 and read(o).strip() == b"hi", "exit %s" % fmt(rc))

# B. Claude Code's launcher line, all three streams NUL + the CRT block
sp = os.path.join(X, "sp ace"); os.makedirs(sp, exist_ok=True)
co = os.path.join(sp, "o.txt")
cl = 'cmd.exe /d /s /c ""chcp.com" 65001 >nul & echo "a & b" > "%s" 2>&1"' % co
for which, app in (("shim", SHIM), ("real", REAL)):
    try: os.remove(co)
    except OSError: pass
    h = nul3(); rc = spawn(app, cl, h, libuv_ignore(h)); close(*h)
    if which == "shim": chk("claude launcher line via shim", rc == 0 and read(co).strip() == b'"a & b"', "exit %s %r" % (fmt(rc), read(co)))
    else: info("control real cmd: claude launcher line", fmt(rc))

# C. exit codes (CRT block + NUL, and pipes)
for code, want in (("0", 0), ("1", 1), ("5", 5), ("9009", 9009), ("-1073741819", 0xC0000005), ("-1", 0xFFFFFFFF)):
    h = nul3(); rc = spawn(SHIM, "cmd /d /c exit %s" % code, h, libuv_ignore(h)); close(*h)
    chk("exit %s (CRT block)" % code, rc == want, fmt(rc))
    r = subprocess.run("cmd /d /c exit %s" % code, executable=SHIM, capture_output=True, timeout=60)
    chk("exit %s (pipes)" % code, r.returncode == want, fmt(r.returncode))
h = nul3(); rc = spawn(SHIM, "cmd /d /c nosuchcommand_s32 2>nul", h, libuv_ignore(h)); close(*h)
ref = subprocess.run("cmd /d /c nosuchcommand_s32 2>nul", executable=REAL, capture_output=True, timeout=60).returncode
chk("unknown command + 2>nul (CRT block) = the real cmd's code with pipes", rc == ref, "%s vs %s" % (fmt(rc), fmt(ref)))
h = nul3(); rc = spawn(SHIM, "cmd /d /c nosuchcommand_s32", h, libuv_ignore(h)); close(*h)
h = nul3(); ref = spawn(REAL, "cmd /d /c nosuchcommand_s32", h, None); close(*h)
chk("unknown command, NUL handles (CRT block) = the real cmd with the same handles, no block", rc == ref, "%s vs %s" % (fmt(rc), fmt(ref)))
r = subprocess.run("cmd /d /c ping -n 2 127.0.0.1", executable=REAL, capture_output=True, timeout=60)
info("ping inside the sandbox", "%s %r" % (fmt(r.returncode), r.stdout[-120:]))

# D. quoting matrix: the shim and the real cmd give the same output and exit code
ab = os.path.join(D, "a b"); os.makedirs(ab, exist_ok=True)
bat = os.path.join(ab, "t.cmd")
with open(bat, "w") as fh: fh.write("@echo arg=[%~1]\r\n")
lines = [
    'cmd /c echo hello "a  b"',
    'cmd.exe /d /s /c ""%s" x & "%s" "y z""' % (bat, bat),
    'cmd /s /c ""%s" "a & b""' % bat,
    "cmd/c echo nospace",
    "cmd.exe/c echo nospace2",
    "CMD/D/C echo upper",
    '"cmd.exe" /c echo quoted0',
    '"cmd.exe"/c echo quoted1',
    '"C:\\not here\\cmd.exe" /c echo bogus0',
    "   cmd   /c   echo   spaced   ",
    'cmd /v:on /c "set x=1& echo !x!"',
    "cmd /u /c echo unicode",
    "cmd /c echo \u00fc\u20ac \u65e5\u672c",
    "cmd /c exit /b 3",
    'cmd /c "echo a | findstr a"',
    'cmd /d /s /c "echo x& echo y"',
    "cmd /c echo %PATH:~0,3% ^& done",
    "cmd /c",
    "cmd /c findstr x",
]
for cl in lines:
    inp = b"x\r\ny\r\n" if cl.endswith("findstr x") else None
    a = subprocess.run(cl, executable=SHIM, input=inp, capture_output=True, timeout=60)
    b = subprocess.run(cl, executable=REAL, input=inp, capture_output=True, timeout=60)
    same = (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr)
    chk("same as real cmd: " + cl, same, "shim %s %r %r | real %s %r %r" % (fmt(a.returncode), a.stdout[:80], a.stderr[:80], fmt(b.returncode), b.stdout[:80], b.stderr[:80]))

# E. nested cmd goes through the shim again
h = nul3(); rc = spawn(SHIM, "cmd /d /c cmd /d /c exit 7", h, libuv_ignore(h)); close(*h)
chk("nested exit 7", rc == 7, fmt(rc))
o = os.path.join(D, "n.txt")
h = nul3(); rc = spawn(SHIM, 'cmd /d /s /c "cmd /d /c echo nested> %s"' % o, h, libuv_ignore(h)); close(*h)
chk("nested redirect", rc == 0 and read(o).strip() == b"nested", "exit %s %r" % (fmt(rc), read(o)))
def images():
    snap = k.CreateToolhelp32Snapshot(2, 0); out = []
    pe = PE(); pe.sz = ctypes.sizeof(PE)
    ok = k.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        if pe.exe.lower() == "cmd.exe":
            hp = k.OpenProcess(0x1000, False, pe.pid)
            if hp:
                n = W.DWORD(1024); buf = ctypes.create_unicode_buffer(1024)
                if k.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(n)): out.append(buf.value.lower())
                close(hp)
        ok = k.Process32NextW(snap, ctypes.byref(pe))
    close(snap)
    return out
SLEEP = 'python -c "import time; time.sleep(%d)"'
p = subprocess.Popen("cmd /d /c cmd /d /c " + SLEEP % 4 + " >nul", executable=SHIM)
time.sleep(1.5)
imgs = images(); p.wait(30)
nshim = sum(1 for i in imgs if i == SHIM.lower()); nreal = sum(1 for i in imgs if i == REAL.lower())
chk("nested: two shims and two real cmds while it runs", nshim == 2 and nreal == 2, "%d shim, %d real: %s" % (nshim, nreal, imgs))

# F. Ctrl+C reaches the real cmd and its child; the shim ends with the same code as an unshimmed run
# (ping exits 1 at once inside the sandbox, so a 10 s Python sleep is the running child)
def ctrlc(app):
    p = subprocess.Popen("cmd /d /c " + SLEEP % 10 + " >nul 2>&1", executable=app)
    time.sleep(2)
    k.SetConsoleCtrlHandler(None, True)
    t0 = time.time(); sent = k.GenerateConsoleCtrlEvent(0, 0)
    try: rc = p.wait(20)
    except subprocess.TimeoutExpired:
        p.kill(); rc = "timeout"
    dt = time.time() - t0
    time.sleep(0.5)
    k.SetConsoleCtrlHandler(None, False)
    return sent, rc, dt
s1, r1, d1 = ctrlc(REAL)
s2, r2, d2 = ctrlc(SHIM)
info("ctrl+c real cmd", "sent %s exit %s after %.2f s" % (s1, fmt(r1), d1))
chk("ctrl+c via shim ends like the real cmd", s2 and r2 == r1 and d2 < 6 and d1 < 6, "sent %s exit %s after %.2f s (real %s %.2f s)" % (s2, fmt(r2), d2, fmt(r1), d1))

# G. Python shell=True (COMSPEC) with DEVNULL
o = os.path.join(D, "sh.txt")
r = subprocess.run("echo sh> %s" % o, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
chk("python shell=True", r.returncode == 0 and read(o).strip() == b"sh", "exit %s" % fmt(r.returncode))

# H. the sandbox cannot change the shim or its folder
def denied(name, fn):
    try:
        fn(); chk(name, False, "succeeded")
    except PermissionError as e: chk(name, True, e.winerror)
    except OSError as e: chk(name, e.winerror == 5, repr(e))
sd = os.path.dirname(SHIM)
denied("tamper: open the shim for writing", lambda: open(SHIM, "r+b").close())
denied("tamper: rename the shim", lambda: os.rename(SHIM, SHIM + ".x"))
denied("tamper: delete the shim", lambda: os.remove(SHIM))
denied("tamper: new file in the shim folder", lambda: open(os.path.join(sd, "x.exe"), "wb").close())
denied("tamper: rename the shim folder", lambda: os.rename(sd, sd + "2"))
print("BAD=%d" % bad, flush=True)
"#####;

    /// Node check run inside the sandbox (argv[2] = the workspace drive root): libuv resolves a bare `cmd.exe` via
    /// PATH (-> the shim) and `exec`/`shell: true` use COMSPEC.
    const CMDSHIM_JS: &str = r#####"
const {spawn, spawnSync, exec, execSync} = require('child_process'), fs = require('fs'), path = require('path');
const X = process.argv[2]; const D = path.join(X, 's32n'); fs.mkdirSync(D, {recursive: true});
let bad = 0;
const chk = (n, ok, d) => { if (!ok) bad++; console.log(`CHK ${ok ? 'PASS' : 'FAIL'} ${n}: ${d}`); };
const hex = c => (typeof c === 'number') ? '0x' + (c >>> 0).toString(16).toUpperCase().padStart(8, '0') : String(c);
const read = p => { try { return fs.readFileSync(p, 'utf8'); } catch (e) { return '<' + e.code + '>'; } };
const run = (file, args, opts) => new Promise(res => {
  let ch; try { ch = spawn(file, args, opts); } catch (e) { return res('throw ' + e.code); }
  ch.on('error', e => res('error ' + e.code)); ch.on('exit', (c, s) => res(c === null ? 'signal ' + s : c));
});
const V = {windowsVerbatimArguments: true, windowsHide: true};
(async () => {
  console.log('node', process.version, 'comspec', process.env.comspec || process.env.ComSpec || process.env.COMSPEC);
  let o = path.join(D, 'n1.txt');
  let c = await run('cmd.exe', ['/d', '/s', '/c', `"echo hi > ${o}"`], Object.assign({stdio: 'ignore'}, V));
  chk('spawn cmd.exe stdio ignore', c === 0 && read(o).trim() === 'hi', `${hex(c)} ${JSON.stringify(read(o))}`);
  o = path.join(D, 'n2.txt');
  let r = spawnSync('cmd.exe', ['/d', '/s', '/c', `"echo hi > ${o}"`], Object.assign({stdio: 'ignore'}, V));
  chk('spawnSync cmd.exe stdio ignore', r.status === 0 && read(o).trim() === 'hi', `${hex(r.status)} ${JSON.stringify(read(o))}`);
  o = path.join(D, 'n3.txt'); let fd = fs.openSync(path.join(D, 'so3.txt'), 'w');
  c = await run('cmd.exe', ['/d', '/s', '/c', `"echo hi > ${o}"`], Object.assign({stdio: ['ignore', fd, 'ignore']}, V)); fs.closeSync(fd);
  chk('spawn cmd.exe stdout = file, redirect', c === 0 && read(o).trim() === 'hi', `${hex(c)} ${JSON.stringify(read(o))}`);
  const so = path.join(D, 'so4.txt'); fd = fs.openSync(so, 'w');
  c = await run('cmd.exe', ['/d', '/c', 'echo to-file& echo err 1>&2 2>nul'], Object.assign({stdio: ['ignore', fd, fd]}, V)); fs.closeSync(fd);
  chk('spawn cmd.exe stdout = file, output lands in the file', c === 0 && read(so).includes('to-file'), `${hex(c)} ${JSON.stringify(read(so))}`);
  o = path.join(D, 'n5.txt');
  c = await run('cmd', ['/d', '/s', '/c', `"echo hi > ${o}"`], Object.assign({stdio: 'ignore'}, V));
  chk('spawn cmd (no extension) stdio ignore', c === 0 && read(o).trim() === 'hi', `${hex(c)} ${JSON.stringify(read(o))}`);
  o = path.join(D, 'n6.txt');
  c = await new Promise(res => { const ch = exec(`echo hi > ${o}`, {windowsHide: true}, () => {}); ch.on('exit', x => res(x)); });
  chk('exec (comspec, pipes)', c === 0 && read(o).trim() === 'hi', `${hex(c)}`);
  o = path.join(D, 'n7.txt'); let ok = 'ok';
  try { execSync(`echo hi > ${o}`, {stdio: 'ignore', windowsHide: true}); } catch (e) { ok = 'status ' + hex(e.status); }
  chk('execSync stdio ignore', ok === 'ok' && read(o).trim() === 'hi', ok);
  o = path.join(D, 'n8.txt');
  c = await new Promise(res => { const ch = spawn(`echo hi > ${o}`, {shell: true, stdio: 'ignore', windowsHide: true}); ch.on('exit', x => res(x)); });
  chk('spawn shell:true stdio ignore', c === 0 && read(o).trim() === 'hi', `${hex(c)}`);
  const sp = path.join(X, 'sp ace'); fs.mkdirSync(sp, {recursive: true}); o = path.join(sp, 'claude.txt');
  c = await run('cmd.exe', ['/d', '/s', '/c', `""chcp.com" 65001 >nul & echo "a & b" > "${o}" 2>&1"`], Object.assign({stdio: ['ignore', 'ignore', 'ignore']}, V));
  chk('claude launcher shape via bare cmd.exe', c === 0 && read(o).trim() === '"a & b"', `${hex(c)} ${JSON.stringify(read(o))}`);
  for (const [code, want] of [['0', 0], ['1', 1], ['5', 5], ['9009', 9009], ['-1073741819', 0xC0000005]]) {
    c = await run('cmd.exe', ['/d', '/c', `exit ${code}`], Object.assign({stdio: 'ignore'}, V));
    chk(`exit ${code} (stdio ignore)`, typeof c === 'number' && (c >>> 0) === want, hex(c));
  }
  o = path.join(D, 'ctl.txt');
  c = await run(path.join(process.env.SystemRoot, 'System32', 'cmd.exe'), ['/d', '/s', '/c', `"echo hi > ${o}"`], Object.assign({stdio: 'ignore'}, V));
  console.log(`INFO control: full-path System32 cmd.exe, stdio ignore -> ${hex(c)}`);
  console.log('BAD=' + bad);
})();
"#####;

    fn image_of(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut n = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &raw mut n) };
        unsafe { CloseHandle(h) };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..n as usize]).to_ascii_lowercase())
    }

    fn env_get(block: &[u16], name: &str) -> Option<String> {
        block.split(|c| *c == 0).map(String::from_utf16_lossy).find_map(|e| {
            let (k, v) = e.split_once('=')?;
            k.eq_ignore_ascii_case(name).then(|| v.to_string())
        })
    }

    /// Host test (M010 Step 8): in a real session the staged shim fixes the cmd crash repros (Python ctypes CRT
    /// blocks, Node spawn/spawnSync/exec with stdio ignore or a file), keeps cmd's quoting, exit codes, nesting
    /// and Ctrl+C, cannot be changed from inside, dies with the job; `[compat] cmd_shim = false` restores the old
    /// PATH/COMSPEC.
    #[test]
    #[ignore = "host: cmd shim"]
    fn host_cmd_shim_in_a_real_session() {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cache = root.join(".tmp").join("m005-cache");
        let (py_tar, node, lic) = (cache.join(PYTHON_ASSET.filename), cache.join(NODE_ASSET.filename), cache.join(NODE_LICENSE_ASSET.filename));
        assert!(py_tar.is_file() && node.is_file() && lic.is_file(), "offline cache incomplete");
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = project_tmp("m010-cmdshim");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        let mut s = Session::start(&opts).expect("session");
        let shim = cmdshim_exe(&dist);
        assert!(shim.is_file(), "shim staged: {}", shim.display());
        assert_eq!(std::fs::read(&shim).unwrap(), std::fs::read(&bin).unwrap(), "the shim is a copy of the exe");
        let comspec = env_get(&s.env_block, "COMSPEC").unwrap();
        assert!(comspec.eq_ignore_ascii_case(&shim.to_string_lossy()), "{comspec}");
        let path = env_get(&s.env_block, "PATH").unwrap();
        assert!(path.split(';').next().unwrap().eq_ignore_ascii_case(&cmdshim_dir(&dist).to_string_lossy()), "{path}");

        let x = s.drive_root.clone();
        let ws = dist.join("workspace");
        std::fs::write(ws.join("s32.py"), CMDSHIM_PY).unwrap();
        std::fs::write(ws.join("s32.js"), CMDSHIM_JS).unwrap();
        let py = dist.join("tools").join("python").join("python.exe");
        let (pc, po) = s.run_command(&py, &crate::join_win32_args(&["python.exe", &format!("{x}s32.py"), &x]), 600).expect("python run");
        println!("python exit {pc}\n{po}");
        let node_exe = dist.join("tools").join("node").join("node.exe");
        let (nc, no) = s.run_command(&node_exe, &crate::join_win32_args(&["node.exe", &format!("{x}s32.js"), &x]), 300).expect("node run");
        println!("node exit {nc}\n{no}");

        // job kill ends the shim and the real cmd (and its child)
        let bg = s
            .spawn_background(
                &py,
                "python.exe -c \"import os,subprocess; subprocess.Popen('cmd /d /c powershell -NoProfile -Command Start-Sleep 120 >nul', executable=os.environ['COMSPEC']).wait()\"",
                std::path::Path::new(&x),
                &[],
            )
            .expect("background");
        let real = system_cmd().to_string_lossy().to_ascii_lowercase();
        let shim_l = shim.to_string_lossy().to_ascii_lowercase();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let found = loop {
            let pids = s.job.live_pids();
            let imgs: Vec<(u32, String)> =
                pids.clone().unwrap_or_default().into_iter().filter_map(|p| image_of(p).map(|i| (p, i))).collect();
            let pick = |want: &str| imgs.iter().find(|(_, i)| i == want || i.ends_with(want)).map(|(p, _)| *p);
            if let (Some(a), Some(b), Some(c)) = (pick(&shim_l), pick(&real), pick(r"\powershell.exe")) {
                break vec![a, b, c];
            }
            assert!(
                std::time::Instant::now() < until,
                "shim/cmd/powershell not seen: {pids:?} {imgs:?}; background exit {:?}: {}",
                bg.exit_code(),
                bg.output_text()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        };
        let handles: Vec<_> = found.iter().map(|p| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, *p) }).collect();
        assert!(handles.iter().all(|h| !h.is_null()), "open {found:?}");
        s.job.terminate(1).expect("job terminate");
        let ended: Vec<bool> = handles.iter().map(|h| unsafe { WaitForSingleObject(*h, 5000) } == WAIT_OBJECT_0).collect();
        for h in handles {
            unsafe { CloseHandle(h) };
        }
        drop(bg);
        println!("job kill: shim/cmd/powershell {found:?} ended {ended:?}");

        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(s);

        // switch off: the old PATH/COMSPEC
        std::fs::write(dist.join("sandbox.local.toml"), "[compat]\ncmd_shim = false\n").unwrap();
        let mut s2 = Session::start(&opts).expect("session 2");
        let comspec2 = env_get(&s2.env_block, "COMSPEC").unwrap();
        let path2 = env_get(&s2.env_block, "PATH").unwrap();
        let (c2, o2) = s2
            .run_command(&py, "python.exe -c \"import os; print(os.environ['COMSPEC']); print(os.environ['PATH'].split(';')[0])\"", 60)
            .expect("python off");
        println!("switch off: exit {c2}: {o2}");
        let outcomes = s2.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(s2);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();

        assert_eq!(pc, 0, "{po}");
        assert!(po.contains("BAD=0") && !po.contains("CHK FAIL"), "{po}");
        assert_eq!(nc, 0, "{no}");
        assert!(no.contains("BAD=0") && !no.contains("CHK FAIL"), "{no}");
        assert!(ended.iter().all(|e| *e), "job kill: {ended:?}");
        assert!(comspec2.to_ascii_lowercase().ends_with(r"\system32\cmd.exe"), "{comspec2}");
        assert!(!path2.to_ascii_lowercase().contains(r"\tools\cmdshim"), "{path2}");
        assert_eq!(c2, 0, "{o2}");
        assert!(o2.to_ascii_lowercase().contains(r"\system32\cmd.exe") && !o2.to_ascii_lowercase().contains(r"\tools\cmdshim"), "{o2}");
    }

    /// S32 reproducer: the real cmd.exe with NUL x3 + a libuv-style CRT block and a redirect; prints the exit codes.
    const S32_CRASH_PY: &str = r#####"
import ctypes, os, struct, sys
from ctypes import wintypes as W
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = W.HANDLE
k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
k.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL, W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
k.CloseHandle.argtypes = [W.HANDLE]
k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
k.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
class SA(ctypes.Structure):
    _fields_ = [("n", W.DWORD), ("sd", ctypes.c_void_p), ("inh", W.BOOL)]
class SI(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("r", W.LPWSTR), ("d", W.LPWSTR), ("t", W.LPWSTR), ("x", W.DWORD), ("y", W.DWORD), ("xs", W.DWORD), ("ys", W.DWORD),
                ("xc", W.DWORD), ("yc", W.DWORD), ("fa", W.DWORD), ("fl", W.DWORD), ("sw", W.WORD), ("cb2", W.WORD), ("r2", ctypes.c_void_p),
                ("hi", W.HANDLE), ("ho", W.HANDLE), ("he", W.HANDLE)]
class PI(ctypes.Structure):
    _fields_ = [("hp", W.HANDLE), ("ht", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]
sa = SA(ctypes.sizeof(SA), None, True)
X = sys.argv[1]; n = int(sys.argv[2]) if len(sys.argv) > 2 else 1
REAL = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
out = os.path.join(X, "s32", "o.txt")
codes = []
for i in range(n):
    h = [k.CreateFileW("NUL", a, 3, ctypes.byref(sa), 3, 0, None) for a in (0x120089, 0x120116, 0x120116)]
    print("S32 handles", " ".join("0x%X" % x for x in h), flush=True)
    b = struct.pack("<i", 3) + bytes([0x41] * 3) + b"".join(struct.pack("<Q", x) for x in h)
    buf = ctypes.create_string_buffer(b, len(b))
    si = SI(); si.cb = ctypes.sizeof(SI); si.fl = 0x101; si.hi, si.ho, si.he = h; si.cb2 = len(b); si.r2 = ctypes.cast(buf, ctypes.c_void_p)
    pi = PI(); cl = ctypes.create_unicode_buffer('cmd.exe /d /s /c "echo hi > %s"' % out)
    if not k.CreateProcessW(REAL, cl, None, None, True, 0x08000000, None, None, ctypes.byref(si), ctypes.byref(pi)):
        codes.append("err%d" % ctypes.get_last_error()); continue
    k.WaitForSingleObject(pi.hp, 900000)
    c = W.DWORD(); k.GetExitCodeProcess(pi.hp, ctypes.byref(c)); codes.append("0x%08X" % c.value)
    for x in h + [pi.hp, pi.ht]: k.CloseHandle(x)
print("S32 codes", " ".join(codes), flush=True)
"#####;

    const S32_CDB_SCRIPT: &str = "sxn ibp\r\n\
sxe -c \".echo S32-INVALID-HANDLE; |.; .lastevent; kP 40; .echo S32-END-CH; gh\" ch\r\n\
sxe -c \".echo S32-MSVCRT-LOAD; |.; kP 30; !handle 0 1; .echo S32-END-LOAD; g\" ld:msvcrt.dll\r\n\
sxe -c \".echo S32-FIRST-CHANCE; |.; .lastevent; r; kP 40; .echo S32-END-FIRST; gn\" -c2 \".echo S32-SECOND-CHANCE; |.; .lastevent; .exr -1; r; kP 40; lmv m cmd; !analyze -v; .echo S32-END-SECOND; q\" av\r\n\
g\r\n";

    /// Set the session job's UI limits and whether DIE_ON_UNHANDLED_EXCEPTION is on (S32 separation, our own job only).
    fn s32_set_job(job: &crate::job::SandboxJob, ui: u32, die: bool) -> Result<(), String> {
        use windows_sys::Win32::System::JobObjects::{
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        };
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        if unsafe { QueryInformationJobObject(job.handle(), JobObjectExtendedLimitInformation, (&raw mut ext).cast(), size, std::ptr::null_mut()) } == 0 {
            return Err("query limits".into());
        }
        if die {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        } else {
            ext.BasicLimitInformation.LimitFlags &= !JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        }
        if unsafe { SetInformationJobObject(job.handle(), JobObjectExtendedLimitInformation, (&raw const ext).cast(), size) } == 0 {
            return Err(format!("set limits: {}", unsafe { windows_sys::Win32::Foundation::GetLastError() }));
        }
        let u = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: ui };
        let usize_ = std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32;
        if unsafe { SetInformationJobObject(job.handle(), JobObjectBasicUIRestrictions, (&raw const u).cast(), usize_) } == 0 {
            return Err(format!("set UI: {}", unsafe { windows_sys::Win32::Foundation::GetLastError() }));
        }
        let mut back = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: 0xFFFF };
        unsafe { QueryInformationJobObject(job.handle(), JobObjectBasicUIRestrictions, (&raw mut back).cast(), usize_, std::ptr::null_mut()) };
        unsafe { QueryInformationJobObject(job.handle(), JobObjectExtendedLimitInformation, (&raw mut ext).cast(), size, std::ptr::null_mut()) };
        println!("S32 job now: UI 0x{:X}, limit flags 0x{:X}", back.UIRestrictionsClass, ext.BasicLimitInformation.LimitFlags);
        Ok(())
    }

    fn copy_tree(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).unwrap();
        for e in std::fs::read_dir(src).unwrap() {
            let e = e.unwrap();
            let to = dst.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &to);
            } else {
                std::fs::copy(e.path(), &to).unwrap();
            }
        }
    }

    /// Spike S32 measurement driver (does nothing unless `CODESBX_S32` is set): `stack` runs the reproducer under
    /// cdb (`.tmp\debuggers\x64\amd64`, copied into the workspace) as the grandparent of cmd.exe and prints the
    /// faulting stack (symbols cached in `.tmp\symbols`); `sep` repeats the reproducer with the job's UI limits
    /// 0xFB/0x00 and DIE_ON_UNHANDLED_EXCEPTION on/off (our own station/desktop only).
    #[test]
    #[ignore = "host: spike S32 (env gated)"]
    fn host_s32_measure() {
        let Ok(mode) = std::env::var("CODESBX_S32") else { return };
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        let top = project_tmp("s32-run");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        let mut s = Session::start(&opts).expect("session");
        let x = s.drive_root.clone();
        let ws = dist.join("workspace");
        std::fs::create_dir_all(ws.join("s32")).unwrap();
        std::fs::write(ws.join("s32").join("crash.py"), S32_CRASH_PY).unwrap();
        let py = dist.join("tools").join("python").join("python.exe");
        let pys = py.to_string_lossy().to_string();
        if mode == "stack" {
            copy_tree(&root.join(".tmp").join("debuggers").join("x64").join("amd64"), &ws.join("dbg"));
            let symbols = root.join(".tmp").join("symbols");
            if symbols.is_dir() {
                copy_tree(&symbols, &ws.join("sym"));
            }
            std::fs::write(ws.join("s32").join("cdb.txt"), S32_CDB_SCRIPT).unwrap();
            let cdb = ws.join("dbg").join("cdb.exe");
            let cl = format!(
                "cdb.exe -o -hd -G -y srv*{x}sym*https://msdl.microsoft.com/download/symbols -cf {x}s32\\cdb.txt \"{pys}\" {x}s32\\crash.py {x} 1"
            );
            let r = s.run_command(&cdb, &cl, 900);
            match &r {
                Ok((c, o)) => println!("S32 cdb exit {c}\n{o}\nS32 END"),
                Err(e) => println!("S32 cdb ERROR {e}"),
            }
            if ws.join("sym").is_dir() {
                copy_tree(&ws.join("sym"), &symbols);
            }
        } else {
            let variants = [(0xFBu32, true), (0x00, true), (0xFB, false), (0x00, false)];
            for (ui, die) in variants {
                s32_set_job(&s.job, ui, die).expect("job limits");
                let r = s.run_command(&py, &crate::join_win32_args(&["python.exe", &format!("{x}s32\\crash.py"), &x, "10"]), 600);
                println!("S32 sep UI 0x{ui:02X} DIE {die}: {r:?}");
            }
            s32_set_job(&s.job, crate::job::SANDBOX_UI_LIMITS, true).expect("restore");
        }
        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(s);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    }
}
