//! M009 final review F11: a staged copy of the exe (`dist\tools\code-sbx-probe.exe`, `dist\tools\link\*`)
//! runs only the in-sandbox subcommands; every other subcommand is refused with a clear error and a
//! non-zero exit code.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_code-sbx");

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".tmp").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(exe: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(exe).args(args).stdin(Stdio::null()).output().expect("run the staged copy");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn m009_staged_copies_refuse_every_subcommand_except_the_in_sandbox_ones() {
    let s = Scratch::new("m009-staged");
    let tools = s.0.join("dist").join("tools");
    std::fs::create_dir_all(tools.join("link")).unwrap();
    let probe = tools.join("code-sbx-probe.exe");
    let other = tools.join("link").join("other-name.exe");
    let root_exe = s.0.join("dist").join("code-sbx.exe");
    for dst in [&probe, &other, &root_exe] {
        std::fs::copy(BIN, dst).unwrap();
    }

    for exe in [&probe, &other] {
        for args in [
            vec![],
            vec!["open"],
            vec!["open", "x"],
            vec!["--version"],
            vec!["help"],
            vec!["about"],
            vec!["shell"],
            vec!["setup"],
            vec!["logout"],
            vec!["cleanup-host", "--dry-run"],
            vec!["self-test"],
            vec!["check-boundary"],
            vec!["audit"],
            vec!["log"],
            vec!["--accept-host-changes"],
            vec!["typo"],
        ] {
            let (code, _out, err) = run(exe, &args);
            assert_ne!(code, 0, "{exe:?} {args:?} must exit non-zero");
            assert!(err.contains("staged helper copy"), "{exe:?} {args:?}: {err}");
        }
    }
    // the hidden in-sandbox subcommands are NOT refused by this rule (they fail on their own terms here)
    let (code, _, err) = run(&probe, &["__relay"]);
    assert_eq!(code, 2);
    assert!(err.contains("usage: code-sbx __relay") && !err.contains("staged helper copy"), "{err}");
    let (code, _, err) = run(&probe, &["__mcp-shell"]);
    assert_ne!(code, 0, "the MCP server refuses to run outside the sandbox");
    assert!(!err.contains("staged helper copy"), "{err}");
    // a user who unpacks code-sbx.exe into a folder called tools (no root exe above it) is not refused
    let lone = s.0.join("C-tools").join("tools");
    std::fs::create_dir_all(&lone).unwrap();
    std::fs::copy(BIN, lone.join("code-sbx.exe")).unwrap();
    let (code, out, _) = run(&lone.join("code-sbx.exe"), &["about"]);
    assert_eq!(code, 0);
    assert!(out.contains("code-sbx"), "{out}");
    // the exe in the dist root is untouched by the rule
    let (code, out, _) = run(&root_exe, &["about"]);
    assert_eq!(code, 0);
    assert!(out.contains("code-sbx"), "{out}");
}

/// M011 Step 4: `code-sbx log` lists the logs and prints the end of security.log (`--all`: all of it),
/// read-only, with or without a session; it is in `--help`.
#[test]
fn m011_log_command_prints_the_log_places_and_the_end_of_security_log() {
    let s = Scratch::new("m011-log");
    let dist = s.0.join("dist");
    let data = dist.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let exe = dist.join("code-sbx.exe");
    std::fs::copy(BIN, &exe).unwrap();

    let (code, out, _) = run(&exe, &["log"]);
    assert_eq!(code, 0);
    assert!(out.contains("security.log") && out.contains("does not exist yet"), "{out}");
    assert!(!data.join("security.log").exists(), "the command never creates a log");

    let text: String = (1..=50).map(|i| format!("event {i:02}\n")).collect();
    std::fs::write(data.join("security.log"), &text).unwrap();
    let (code, out, _) = run(&exe, &["log"]);
    assert_eq!(code, 0);
    assert!(out.contains("event 11") && out.contains("event 50") && !out.contains("event 10"), "{out}");
    let (code, out, _) = run(&exe, &["log", "--all"]);
    assert_eq!(code, 0);
    assert!(out.contains("event 01") && out.contains("event 50"), "{out}");
    assert_eq!(std::fs::read_to_string(data.join("security.log")).unwrap(), text);

    let (_, help, _) = run(&exe, &["--help"]);
    assert!(help.contains("log [--all]"), "{help}");
}

fn u16_at(b: &[u8], o: usize) -> usize {
    usize::from(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn u32_at(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize
}

/// File offset of an RVA (through the section table).
fn rva_to_off(b: &[u8], pe: usize, rva: usize) -> usize {
    let (n, opt_size) = (u16_at(b, pe + 6), u16_at(b, pe + 20));
    let first = pe + 24 + opt_size;
    for i in 0..n {
        let s = first + i * 40;
        let (vsize, va, raw_size, raw) = (u32_at(b, s + 8), u32_at(b, s + 12), u32_at(b, s + 16), u32_at(b, s + 20));
        if rva >= va && rva < va + vsize.max(raw_size) {
            return raw + (rva - va);
        }
    }
    panic!("rva {rva:#x} is in no section");
}

/// M011 H4 (DLL planting): the PE load config of code-sbx.exe carries DependentLoadFlags = 0x800
/// (LOAD_LIBRARY_SEARCH_SYSTEM32), and a copy with a non-DLL file named like each of its imports beside
/// it still starts: the planted files are never loaded (without the flag the start fails with
/// STATUS_INVALID_IMAGE_NOT_MZ). Nothing is executed from the planted files (they are not images).
#[test]
fn m011_static_dll_imports_load_from_system32_only() {
    let b = std::fs::read(BIN).unwrap();
    let pe = u32_at(&b, 0x3c);
    assert_eq!(&b[pe..pe + 4], b"PE\0\0");
    let opt = pe + 24;
    assert_eq!(u16_at(&b, opt), 0x20b, "PE32+");
    assert_eq!(u32_at(&b, pe + 8), 0, "TimeDateStamp 0 (reproducible link)");
    let stack_reserve = u32_at(&b, opt + 72) as u64 | ((u32_at(&b, opt + 76) as u64) << 32);
    assert_eq!(stack_reserve, 2 * 1024 * 1024, "2 MiB main-thread stack");
    let dd = opt + 112;
    let (lc_rva, lc_size) = (u32_at(&b, dd + 10 * 8), u32_at(&b, dd + 10 * 8 + 4));
    assert!(lc_rva != 0 && lc_size >= 0x50, "load-config directory present: rva {lc_rva:#x} size {lc_size:#x}");
    let lc = rva_to_off(&b, pe, lc_rva);
    assert!(u32_at(&b, lc) >= 0x50, "load-config Size covers DependentLoadFlags");
    assert_eq!(u16_at(&b, lc + 0x4E), 0x800, "DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32");

    // the import names
    let imp = rva_to_off(&b, pe, u32_at(&b, dd + 8));
    let mut names = Vec::new();
    for i in 0.. {
        let d = imp + i * 20;
        let name_rva = u32_at(&b, d + 12);
        if name_rva == 0 {
            break;
        }
        let o = rva_to_off(&b, pe, name_rva);
        let end = b[o..].iter().position(|&c| c == 0).unwrap();
        names.push(String::from_utf8_lossy(&b[o..o + end]).to_ascii_lowercase());
    }
    for dll in ["dwmapi.dll", "winhttp.dll", "userenv.dll", "iphlpapi.dll", "bcrypt.dll"] {
        assert!(names.iter().any(|n| n == dll), "{dll} is a static import: {names:?}");
    }

    let s = Scratch::new("m011-dllplant");
    let exe = s.0.join("code-sbx.exe");
    std::fs::copy(BIN, &exe).unwrap();
    for n in &names {
        std::fs::write(s.0.join(n), b"code-sbx test: not a DLL").unwrap();
    }
    // no loader error box if the rule ever breaks: the child inherits this error mode
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetErrorMode};
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    }
    let (code, out, err) = run(&exe, &["--version"]);
    assert_eq!(code, 0, "the copy starts although {} planted files lie beside it: {out} {err}", names.len());
    assert!(out.contains("code-sbx v"), "{out}");
}
