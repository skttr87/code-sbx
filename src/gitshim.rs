//! `git` console launcher (v0.1.6).
//!
//! Workaround for git-for-windows/git#6618 (PR #6619); remove this launcher when a MinGit with the fix is pinned.
//!
//! Inside the sandbox every git that writes to a console (the IDE terminal) prints its output and then exits with
//! 0xC0000008 (STATUS_INVALID_HANDLE): git's builtin tail `fclose(stdout)` closes the console handle, then an
//! atexit handler (`reset_std_console`, compat/winansi.c) calls `SetConsoleMode` on that closed handle through
//! `GetStdHandle(STD_OUTPUT_HANDLE)`; AppContainer processes run with strict handle checks, so it raises.
//! Measured (knowledge.md, section 1): when `STARTUPINFO.hStdOutput` (the handle the atexit handler uses) and CRT fd 1
//! (the handle `fclose(stdout)` closes) are two DIFFERENT duplicates of the console handle, git exits 0.
//!
//! `tools\gitshim\git.exe` is a copy of code-sbx.exe (sandbox read/execute only) dispatched by its file name and
//! first on the sandbox PATH after the cmd shim. It starts `<dist>\tools\git\ucrt64\bin\git.exe` (derived from its own
//! path, never a PATH lookup) with the raw command-line tail, the same env, cwd, console and job, waits and returns
//! git's exact exit code. Only when the effective stdout is a console it gives the child a 3-entry CRT block whose fd 1
//! is a duplicate of that handle; otherwise it is a pure passthrough exactly like the cmd shim.

use std::path::{Path, PathBuf};

pub const GITSHIM_DIR: &str = "gitshim";
pub const GIT_EXE_NAME: &str = "git.exe";

/// lowio flags of the CRT block entries
pub const FLAG_FILE: u8 = 0x01;
pub const FLAG_PIPE: u8 = 0x08 | 0x01;
pub const FLAG_CHAR: u8 = 0x40 | 0x01;

/// `<dist>\tools\gitshim`
pub fn gitshim_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join(GITSHIM_DIR)
}

/// `<dist>\tools\gitshim\git.exe`
pub fn gitshim_exe(dist_root: &Path) -> PathBuf {
    gitshim_dir(dist_root).join(GIT_EXE_NAME)
}

/// Copy `src` to `<dist>\tools\gitshim\git.exe` (skipped when the bytes match, see `stage_copy`).
pub fn stage_git_shim(dist_root: &Path, src: &Path) -> Result<PathBuf, String> {
    let dir = gitshim_dir(dist_root);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let dst = dir.join(GIT_EXE_NAME);
    crate::stage_copy(src, &dst)?;
    Ok(dst)
}

/// The real git of the dist that holds the launcher `exe` (`<dist>\tools\gitshim\git.exe` ->
/// `<dist>\tools\git\ucrt64\bin\git.exe`). `None` when `exe` has no grandparent folder.
pub fn real_git_for(exe: &Path) -> Option<PathBuf> {
    let tools = exe.parent()?.parent()?;
    Some(tools.join("git").join("ucrt64").join("bin").join(GIT_EXE_NAME))
}

/// What a std handle is, as far as the CRT block needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HKind {
    Invalid,
    Console,
    Char,
    Pipe,
    File,
}

impl HKind {
    pub fn flags(self) -> u8 {
        match self {
            HKind::Invalid => 0,
            HKind::Console | HKind::Char => FLAG_CHAR,
            HKind::Pipe => FLAG_PIPE,
            HKind::File => FLAG_FILE,
        }
    }
}

/// Classify a std handle (`GetConsoleMode`, then `GetFileType`).
pub fn kind_of(h: usize) -> HKind {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, FILE_TYPE_PIPE, GetFileType};
    use windows_sys::Win32::System::Console::GetConsoleMode;
    if h == 0 || h == usize::MAX {
        return HKind::Invalid;
    }
    let hh = h as windows_sys::Win32::Foundation::HANDLE;
    let mut mode = 0u32;
    if unsafe { GetConsoleMode(hh, &raw mut mode) } != 0 {
        return HKind::Console;
    }
    match unsafe { GetFileType(hh) } {
        t if t == FILE_TYPE_CHAR => HKind::Char,
        t if t == FILE_TYPE_PIPE => HKind::Pipe,
        _ => HKind::File,
    }
}

/// `int count; u8 flags[count]; HANDLE handles[count]` (unaligned, little endian), the lpReserved2 layout.
pub fn crt_block(handles: &[usize], flags: &[u8]) -> Vec<u8> {
    debug_assert_eq!(handles.len(), flags.len());
    let mut b = (flags.len() as i32).to_le_bytes().to_vec();
    b.extend_from_slice(flags);
    for h in handles {
        b.extend_from_slice(&h.to_le_bytes());
    }
    b
}

/// The 3-entry block for the console case: fd 0 and fd 2 are the std handles the child also gets in
/// `STARTUPINFO` (flags by kind, an invalid one is `-1` with no flags), fd 1 is `dup_out`, a duplicate of the
/// console stdout, so `fclose(stdout)` and the atexit `SetConsoleMode` no longer share one handle.
/// `None` unless the effective stdout is a console: every other case is a passthrough without a block.
pub fn split_block(std: [usize; 3], kinds: [HKind; 3], dup_out: usize) -> Option<Vec<u8>> {
    if kinds[1] != HKind::Console {
        return None;
    }
    let h = |i: usize| if kinds[i] == HKind::Invalid { usize::MAX } else { std[i] };
    Some(crt_block(&[h(0), dup_out, h(2)], &[kinds[0].flags(), HKind::Console.flags(), kinds[2].flags()]))
}

fn duplicate_for_child(h: usize) -> Option<usize> {
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut out: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let me = unsafe { GetCurrentProcess() };
    let ok = unsafe { DuplicateHandle(me, h as _, me, &raw mut out, 0, 1, DUPLICATE_SAME_ACCESS) };
    (ok != 0 && !out.is_null()).then_some(out as usize)
}

/// Entry point of the staged `git.exe`: returns git's exit code (as i32; `process::exit` passes the same 32 bits).
pub fn run_git_shim() -> i32 {
    use std::os::windows::ffi::OsStrExt;

    let exe = std::env::current_exe().unwrap_or_default();
    let real = match real_git_for(&exe) {
        Some(p) if p.is_file() && !same_path(&p, &exe) => p,
        other => {
            let shown = other.map(|p| p.display().to_string()).unwrap_or_else(|| exe.display().to_string());
            eprintln!("git (code-sbx): the real git is missing: {shown}");
            return 127;
        }
    };
    let real_w: Vec<u16> = real.as_os_str().encode_wide().collect();
    let raw = crate::cmdshim::raw_command_line();
    let mut cl = crate::cmdshim::real_command_line(&real_w, crate::cmdshim::cmd_tail(&raw));
    cl.push(0);
    let mut app = real_w;
    app.push(0);

    let inh = crate::cmdshim::inherited_std();
    let std = inh.std_h.map(|h| h as usize);
    let kinds = std.map(kind_of);
    let mut block = None;
    let mut dups = Vec::new();
    if kinds[1] == HKind::Console {
        if let Some(d) = duplicate_for_child(std[1]) {
            block = split_block(std, kinds, d);
            dups.push(d as windows_sys::Win32::Foundation::HANDLE);
        }
    }
    crate::cmdshim::spawn_wait("git", &real.display().to_string(), &app, cl, &inh, block.as_deref(), &dups)
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn the_real_git_is_derived_from_the_launcher_path() {
        let exe = Path::new(r"D:\x\dist\tools\gitshim\git.exe");
        assert_eq!(real_git_for(exe).unwrap(), Path::new(r"D:\x\dist\tools\git\ucrt64\bin\git.exe"));
        assert_eq!(gitshim_exe(Path::new(r"D:\x\dist")), exe);
        assert!(!same_path(&real_git_for(exe).unwrap(), exe));
        assert!(real_git_for(Path::new("git.exe")).is_none());
    }

    #[test]
    fn the_split_block_has_three_entries_with_a_different_fd1_handle() {
        let std = [0x10, 0x20, 0x30];
        let b = split_block(std, [HKind::Console; 3], 0x99).unwrap();
        assert_eq!(b.len(), 4 + 3 + 3 * std::mem::size_of::<usize>());
        assert_eq!(&b[..4], &3i32.to_le_bytes());
        assert_eq!(&b[4..7], &[0x41, 0x41, 0x41]);
        // the child's own parser agrees (our CRT block reader, FOPEN set on all three)
        assert_eq!(crate::cmdshim::crt_std_handles(&b), [Some(0x10), Some(0x99), Some(0x30)]);
        assert_ne!(crate::cmdshim::crt_std_handles(&b)[1], Some(std[1]));
    }

    #[test]
    fn fd0_and_fd2_follow_their_kind_and_invalid_ones_are_unused() {
        let b = split_block([0x10, 0x20, 0x30], [HKind::Pipe, HKind::Console, HKind::File], 0x99).unwrap();
        assert_eq!(&b[4..7], &[0x09, 0x41, 0x01]);
        let b = split_block([0, 0x20, usize::MAX], [HKind::Invalid, HKind::Console, HKind::Invalid], 0x99).unwrap();
        assert_eq!(&b[4..7], &[0x00, 0x41, 0x00]);
        assert_eq!(crate::cmdshim::crt_std_handles(&b), [None, Some(0x99), None]);
    }

    #[test]
    fn only_a_console_stdout_splits() {
        let std = [0x10, 0x20, 0x30];
        for k in [HKind::Invalid, HKind::Char, HKind::Pipe, HKind::File] {
            assert!(split_block(std, [HKind::Console, k, HKind::Console], 0x99).is_none(), "{k:?}");
        }
        assert!(split_block(std, [HKind::Pipe, HKind::Console, HKind::Pipe], 0x99).is_some());
    }

    #[test]
    fn kinds_of_real_handles() {
        use std::os::windows::io::AsRawHandle;
        assert_eq!(kind_of(0), HKind::Invalid);
        assert_eq!(kind_of(usize::MAX), HKind::Invalid);
        let (r, wr) = std::io::pipe().unwrap();
        assert_eq!(kind_of(r.as_raw_handle() as usize), HKind::Pipe);
        assert_eq!(kind_of(wr.as_raw_handle() as usize), HKind::Pipe);
        let f = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(kind_of(f.as_raw_handle() as usize), HKind::File);
        let nul = std::fs::OpenOptions::new().write(true).open("NUL").unwrap();
        assert_eq!(kind_of(nul.as_raw_handle() as usize), HKind::Char);
    }

    #[test]
    fn the_command_line_tail_is_forwarded_verbatim() {
        let real = w(r"D:\x\dist\tools\git\ucrt64\bin\git.exe");
        let line = |raw: &str| {
            let raw = w(raw);
            String::from_utf16(&crate::cmdshim::real_command_line(&real, crate::cmdshim::cmd_tail(&raw))).unwrap()
        };
        let head = r#""D:\x\dist\tools\git\ucrt64\bin\git.exe""#;
        assert_eq!(line("git status"), format!("{head} status"));
        assert_eq!(line(r#""D:\x\dist\tools\gitshim\git.exe" log --format="%an  %ae" -1"#), format!(r#"{head} log --format="%an  %ae" -1"#));
        assert_eq!(line(r#"git -c "alias.x=!echo ""a b"" & c" x"#), format!(r#"{head} -c "alias.x=!echo ""a b"" & c" x"#));
        assert_eq!(line("git\t--version  "), format!("{head}\t--version  "));
        assert_eq!(line("git"), head);
        assert_eq!(line("git commit -m \"ü€ 日本\""), format!("{head} commit -m \"ü€ 日本\""));
    }

    #[test]
    fn staging_copies_once_and_keeps_a_fresh_copy() {
        let top = std::env::current_dir().unwrap().join(".tmp").join(format!("gitshim-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(&top).unwrap();
        let src = top.join("code-sbx.exe");
        std::fs::write(&src, b"exe-bytes").unwrap();
        let dst = stage_git_shim(&top.join("dist"), &src).unwrap();
        assert_eq!(dst, gitshim_exe(&top.join("dist")));
        assert_eq!(std::fs::read(&dst).unwrap(), b"exe-bytes");
        std::fs::write(&src, b"exe-bytes-2").unwrap();
        stage_git_shim(&top.join("dist"), &src).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"exe-bytes-2");
        let _ = std::fs::remove_dir_all(&top);
    }

    // ------------------------------------------------------------------ host test (real session)

    /// Python run inside the sandbox (argv[1] = the workspace drive root). Pipe cases through `subprocess` (no console),
    /// console cases through a ConPTY of its own: PowerShell in the pty runs plain `git` (PATH = the launcher).
    /// Prints `CHK PASS|FAIL <name>: ...`, `INFO ...` and `BAD=<n>`.
    const GITSHIM_PY: &str = r#####"
import ctypes, os, re, shutil, statistics, subprocess, sys, threading, time
from ctypes import wintypes as W
sys.stdout.reconfigure(errors="backslashreplace")
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreatePipe.argtypes = [ctypes.POINTER(W.HANDLE), ctypes.POINTER(W.HANDLE), ctypes.c_void_p, W.DWORD]
k.CreatePseudoConsole.argtypes = [W.DWORD, W.HANDLE, W.HANDLE, W.DWORD, ctypes.POINTER(ctypes.c_void_p)]
k.CreatePseudoConsole.restype = ctypes.c_long
k.ClosePseudoConsole.argtypes = [ctypes.c_void_p]
k.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.POINTER(ctypes.c_size_t)]
k.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, W.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
k.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL, W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
k.ReadFile.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD), ctypes.c_void_p]
k.WriteFile.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD), ctypes.c_void_p]
k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
k.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
k.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
k.CloseHandle.argtypes = [W.HANDLE]
class SI(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("r", W.LPWSTR), ("d", W.LPWSTR), ("t", W.LPWSTR), ("x", W.DWORD), ("y", W.DWORD), ("xs", W.DWORD), ("ys", W.DWORD),
                ("xc", W.DWORD), ("yc", W.DWORD), ("fa", W.DWORD), ("fl", W.DWORD), ("sw", W.WORD), ("cb2", W.WORD), ("r2", ctypes.c_void_p),
                ("hi", W.HANDLE), ("ho", W.HANDLE), ("he", W.HANDLE)]
class SIEX(ctypes.Structure):
    _fields_ = [("si", SI), ("attr", ctypes.c_void_p)]
class PI(ctypes.Structure):
    _fields_ = [("hp", W.HANDLE), ("ht", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]

X = sys.argv[1]
D = os.path.join(X, "gp"); os.makedirs(D, exist_ok=True)
PS = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
LAUNCHER = shutil.which("git")
REAL = os.path.join(os.path.dirname(os.path.dirname(LAUNCHER)), "git", "ucrt64", "bin", "git.exe") if LAUNCHER else ""
bad = 0
def chk(name, ok, detail=""):
    global bad
    if not ok: bad += 1
    print("CHK %s %s: %s" % ("PASS" if ok else "FAIL", name, str(detail).replace("\r", " ").replace("\n", " / ")[:600]), flush=True)
def info(name, detail): print("INFO %s: %s" % (name, str(detail)[:600]), flush=True)
def fmt(c): return ("0x%08X" % c) if isinstance(c, int) and c >= 0 else str(c)

chk("PATH git is the launcher", bool(LAUNCHER) and LAUNCHER.lower().endswith("\\tools\\gitshim\\git.exe"), LAUNCHER)
chk("the real git exists", os.path.isfile(REAL), REAL)

# ---- ConPTY harness
RE_Q = re.compile(rb"\x1b\[\??(?:0)?c|\x1b\[\??6n")
RE_ESC = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]")
def run_pty(script, timeout=120):
    path = os.path.join(D, "case.ps1")
    with open(path, "w") as f: f.write(script)
    in_r, in_w, out_r, out_w = W.HANDLE(), W.HANDLE(), W.HANDLE(), W.HANDLE()
    assert k.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), None, 0)
    assert k.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), None, 0)
    hpc = ctypes.c_void_p()
    hr = k.CreatePseudoConsole(400 | (50 << 16), in_r, out_w, 0, ctypes.byref(hpc))
    if hr != 0: return ("CreatePseudoConsole hr=0x%08X" % (hr & 0xFFFFFFFF)), b"", b""
    k.CloseHandle(in_r); k.CloseHandle(out_w)
    size = ctypes.c_size_t()
    k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    attr = ctypes.create_string_buffer(size.value)
    assert k.InitializeProcThreadAttributeList(attr, 1, 0, ctypes.byref(size))
    assert k.UpdateProcThreadAttribute(attr, 0, 0x20016, hpc, ctypes.sizeof(ctypes.c_void_p), None, None)
    si = SIEX(); si.si.cb = ctypes.sizeof(SIEX); si.si.fl = 0x100  # STARTF_USESTDHANDLES with NULL handles
    si.attr = ctypes.cast(attr, ctypes.c_void_p)
    pi = PI()
    cl = ctypes.create_unicode_buffer('"%s" -NoProfile -ExecutionPolicy Bypass -File "%s"' % (PS, path))
    ok = k.CreateProcessW(PS, cl, None, None, False, 0x80000, None, X, ctypes.byref(si), ctypes.byref(pi))
    if not ok: return ("CreateProcess error %d" % ctypes.get_last_error()), b"", b""
    k.CloseHandle(pi.ht)
    buf = bytearray(); answered = set()
    def reader():
        tmp = ctypes.create_string_buffer(65536); n = W.DWORD(); w = W.DWORD()
        while k.ReadFile(out_r, tmp, 65536, ctypes.byref(n), None) and n.value:
            buf.extend(tmp.raw[:n.value])
            for m in RE_Q.finditer(bytes(buf)):
                if m.start() in answered: continue
                answered.add(m.start())
                reply = b"\x1b[1;1R" if m.group(0).endswith(b"6n") else b"\x1b[?61;4c"
                k.WriteFile(in_w, reply, len(reply), ctypes.byref(w), None)
    t = threading.Thread(target=reader, daemon=True); t.start()
    r = k.WaitForSingleObject(pi.hp, timeout * 1000)
    c = W.DWORD()
    if r != 0:
        k.TerminateProcess(pi.hp, 1); code = "timeout"
    else:
        k.GetExitCodeProcess(pi.hp, ctypes.byref(c)); code = c.value
    k.CloseHandle(pi.hp)
    k.ClosePseudoConsole(hpc)
    t.join(15)
    raw = bytes(buf)
    return code, raw, RE_ESC.sub(b"", raw).decode("utf-8", "replace").replace("\r", "")

# ---- repos (pipe mode, through the launcher)
def git(*a, **kw):
    return subprocess.run(["git"] + list(a), capture_output=True, **kw)
R1, R2, NR = os.path.join(D, "repo"), os.path.join(D, "repo2"), os.path.join(D, "norepo")
os.makedirs(NR, exist_ok=True)
for r in (R1, R2):
    git("init", "-q", r)
    with open(os.path.join(r, "a.txt"), "w") as f: f.write("one\n")
    git("-C", r, "add", "a.txt"); git("-C", r, "commit", "-q", "-m", "first")
    with open(os.path.join(r, "a.txt"), "w") as f: f.write("two\n")
git("-C", R2, "add", "a.txt")
with open(os.path.join(D, "ed.ps1"), "w") as f: f.write("param($f)\nSet-Content -LiteralPath $f -Value 'edited by the launcher test'\nexit 0\n")

# ---- pipes, no console
r = git("--version"); chk("pipe: git --version", r.returncode == 0 and r.stdout.startswith(b"git version"), "%s %r" % (fmt(r.returncode), r.stdout))
r = git("rev-parse", "--verify", "nope"); chk("pipe: exit 128 propagates", r.returncode == 128, "%s %r" % (fmt(r.returncode), r.stderr))
r = subprocess.run(["git", "hash-object", "--stdin"], input=b"abc\n", capture_output=True)
chk("pipe: stdin works (hash-object --stdin)", r.returncode == 0 and r.stdout.strip() == b"8baef1b4abc478178b004d62031cf7fe6db6f903", "%s %r" % (fmt(r.returncode), r.stdout))
r = git("-C", R1, "log", "-1", "--format=%an"); chk("pipe: log -1 --format=%an", r.returncode == 0 and r.stdout.strip() == b"user", "%s %r" % (fmt(r.returncode), r.stdout))
r = git("-C", R1, "status", "--porcelain"); chk("pipe: status --porcelain sees the change", r.returncode == 0 and b"a.txt" in r.stdout, "%s %r" % (fmt(r.returncode), r.stdout))
r = git("-C", NR, "status"); chk("pipe: not a repository = 128", r.returncode == 128 and b"not a git repository" in r.stderr, "%s %r" % (fmt(r.returncode), r.stderr))
r = git("-C", R1, "-c", "alias.q=!echo ok", "q"); chk("pipe: ! alias through the launcher", r.returncode == 0 and r.stdout.strip() == b"ok", "%s %r" % (fmt(r.returncode), r.stdout))

# ---- console (ConPTY), plain `git` from PowerShell
def case(name, script, want_code, check, show=False):
    code, raw, text = run_pty(script)
    ok = code == want_code and check(raw, text)
    chk("pty: " + name, ok, "exit %s out %r" % (fmt(code) if isinstance(code, int) else code, text[-300:]))
    return code, raw, text
case("git --version", "git --version\nexit $LASTEXITCODE\n", 0, lambda raw, t: "git version" in t)
case("git status", "Set-Location '%s'\ngit status\nexit $LASTEXITCODE\n" % R1, 0, lambda raw, t: "a.txt" in t)
case("git log -1 --format=%an", "Set-Location '%s'\ngit log -1 --format=%%an\nexit $LASTEXITCODE\n" % R1, 0, lambda raw, t: re.search(r"(^|\n)user\n", t) is not None)
case("git log", "Set-Location '%s'\ngit log\nexit $LASTEXITCODE\n" % R1, 0, lambda raw, t: "first" in t)
case("not a repository = 128 with its stderr text", "Set-Location '%s'\ngit status\nexit $LASTEXITCODE\n" % NR, 128, lambda raw, t: "not a git repository" in t)
case("colour ESC[31m with color.ui=auto", "Set-Location '%s'\ngit -c color.ui=auto status\nexit $LASTEXITCODE\n" % R1, 0, lambda raw, t: b"\x1b[31m" in raw)
srcf = os.path.join(D, "src.txt")
case("(Get-Command git).Source is the launcher", "(Get-Command git).Source | Set-Content -LiteralPath '%s'\nexit 0\n" % srcf, 0,
     lambda raw, t: open(srcf).read().strip().lower().endswith("\\tools\\gitshim\\git.exe"))
subj = os.path.join(D, "subj.txt")
case("git commit with a console editor", "$env:GIT_EDITOR = 'powershell -NoProfile -ExecutionPolicy Bypass -File %s'\ngit -C '%s' commit\n$c = $LASTEXITCODE\ngit -C '%s' log -1 --format=%%s | Set-Content -LiteralPath '%s'\nexit $c\n"
     % (os.path.join(D, "ed.ps1").replace("\\", "/"), R2, R2, subj), 0, lambda raw, t: open(subj).read().strip() == "edited by the launcher test")
code, raw, t = run_pty("& '%s' --version\nexit $LASTEXITCODE\n" % REAL)
info("control: the real git directly in the pty (the bug, git-for-windows/git#6618)", "%s %r" % (fmt(code) if isinstance(code, int) else code, t[-120:]))

# ---- start cost (pipe mode): `git --version` x20, launcher vs the real git
def median_ms(exe):
    xs = []
    for _ in range(20):
        t0 = time.perf_counter(); subprocess.run([exe, "--version"], capture_output=True); xs.append((time.perf_counter() - t0) * 1000)
    return statistics.median(xs)
median_ms(REAL)
info("cost: median git --version ms, launcher / direct", "%.1f / %.1f" % (median_ms(LAUNCHER), median_ms(REAL)))
print("BAD=%d" % bad)
"#####;

    /// Host test: in a real session the staged launcher is first on PATH, runs the real git by full path, gives plain
    /// `git` exit 0 on a ConPTY console (git-for-windows/git#6618), passes pipes, stdin and exit codes through, and
    /// lets a console editor run.
    #[test]
    #[ignore = "host: git console launcher"]
    fn host_git_launcher_in_a_real_session() {
        use crate::desktop::{Station, compare_snapshots, host_test_lock};
        use crate::download::{MINGIT_ASSET, PYTHON_ASSET};
        use crate::env_host_tests::{TmpGuard, project_tmp};
        use crate::session::{Session, SessionOptions, teardown_problems};
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cache = root.join(".tmp").join("m005-cache");
        let (py_tar, git_zip) = (cache.join(PYTHON_ASSET.filename), cache.join(MINGIT_ASSET.filename));
        assert!(py_tar.is_file() && git_zip.is_file(), "offline cache incomplete");
        let bin = crate::env_host_tests::debug_exe();
        let top = project_tmp("gitshim-host");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");
        crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        let mut s = Session::start(&opts).expect("session");
        let shim = gitshim_exe(&dist);
        assert_eq!(std::fs::read(&shim).unwrap(), std::fs::read(&bin).unwrap(), "the launcher is a copy of the exe");
        let x = s.drive_root.clone();
        std::fs::write(dist.join("workspace").join("gitshim.py"), GITSHIM_PY).unwrap();
        let py = dist.join("tools").join("python").join("python.exe");
        let r = s.run_command(&py, &crate::join_win32_args(&["python.exe", &format!("{x}gitshim.py"), &x]), 900);
        let outcomes = s.teardown();
        let (c, o) = r.expect("python run");
        println!("python exit {c}\n{o}");
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(c, 0, "{o}");
        assert!(o.contains("BAD=0") && !o.contains("CHK FAIL"), "{o}");
        for name in [
            "PATH git is the launcher",
            "pipe: stdin works",
            "pty: git --version",
            "pty: git status",
            "pty: git log -1 --format=%an",
            "pty: git log",
            "pty: not a repository = 128",
            "pty: colour ESC[31m",
            "pty: (Get-Command git).Source is the launcher",
            "pty: git commit with a console editor",
        ] {
            assert!(o.contains(&format!("CHK PASS {name}")), "{name}: {o}");
        }
    }
}