//! `py` launcher stand-in (M010 Step 7a): `tools\link\py.exe` is a copy of code-sbx.exe that dispatches on its
//! own file name (like the other link tools; sandbox read/execute only, never writable). It forwards to the
//! sandbox's bundled Python (`tools\python\python.exe`) with the raw command-line tail, so quoting survives;
//! stdin/stdout/stderr are inherited and the exit code is passed through. Version selectors other than the
//! bundled Python 3 are refused with a message and a non-zero exit code.

use std::path::{Path, PathBuf};

use crate::download::PYTHON_ASSET;
use crate::link::command_line_tail;

pub const PY_EXE_NAME: &str = "py.exe";
/// Exit code for a refused selector (the same value the Windows `py` launcher uses for "no matching Python").
pub const REFUSED_EXIT: i32 = 103;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PyAction {
    /// run the sandbox Python with exactly this argument tail (may be empty)
    Forward(String),
    /// print this message to stderr and exit `REFUSED_EXIT`
    Refuse(String),
}

/// `(major.minor, full version)` of the bundled Python, e.g. `("3.12", "3.12.16")`.
pub fn bundled_version() -> (String, String) {
    let full = PYTHON_ASSET.version.split('+').next().unwrap_or(PYTHON_ASSET.version).to_string();
    let mm = full.split('.').take(2).collect::<Vec<_>>().join(".");
    (mm, full)
}

fn refusal(selector: &str, why: &str) -> PyAction {
    let (mm, full) = bundled_version();
    PyAction::Refuse(format!(
        "py (code-sbx): {why} ({selector}). Only Python {mm} ({full}, the sandbox's own) is available. \
         Use `py`, `py -3` or `py -{mm}`."
    ))
}

/// Whether a leading `-3`, `-3.12`, `-3-64` or `-3.12-64` selector names the bundled Python.
fn selector_matches(sel: &str, mm: &str) -> bool {
    let Some(rest) = sel.strip_prefix('-') else { return false };
    let rest = rest.strip_suffix("-64").unwrap_or(rest);
    rest == "3" || rest == mm
}

/// Decide from the raw command-line tail (everything after argv[0], verbatim).
pub fn decide_py(tail: &str) -> PyAction {
    let (mm, _) = bundled_version();
    let tail = tail.trim_start_matches([' ', '\t']);
    let end = tail.find([' ', '\t']).unwrap_or(tail.len());
    let (first, rest) = tail.split_at(end);
    let is_selector = first.len() >= 2
        && first.starts_with('-')
        && (first.as_bytes()[1].is_ascii_digit() || first.starts_with("-V:") || first == "--list" || first == "--list-paths");
    if !is_selector {
        // `py`, `py --version`, `py -V`, `py script args`, `py -c ...`, `py -m ...`: verbatim
        return PyAction::Forward(tail.to_string());
    }
    if first.starts_with("-0") || first.starts_with("--list") {
        return refusal(first, "listing installed Pythons is not supported");
    }
    if selector_matches(first, &mm) {
        PyAction::Forward(rest.trim_start_matches([' ', '\t']).to_string())
    } else {
        refusal(first, "this Python version is not available")
    }
}

/// `<dist>\tools\python\python.exe` for a launcher at `<dist>\tools\link\py.exe`.
pub fn python_for(exe: &Path) -> Option<PathBuf> {
    let tools = exe.parent()?.parent()?;
    Some(tools.join("python").join("python.exe"))
}

fn raw_command_line() -> String {
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Entry point of the staged `py.exe`.
pub fn run_py() -> i32 {
    use std::os::windows::process::CommandExt;
    let raw = raw_command_line();
    let tail = match decide_py(command_line_tail(&raw)) {
        PyAction::Refuse(msg) => {
            eprintln!("{msg}");
            return REFUSED_EXIT;
        }
        PyAction::Forward(t) => t,
    };
    let Some(python) = std::env::current_exe().ok().and_then(|e| python_for(&e)).filter(|p| p.is_file()) else {
        eprintln!("py (code-sbx): the sandbox Python (tools\\python\\python.exe) was not found");
        return 1;
    };
    let mut cmd = std::process::Command::new(&python);
    if !tail.is_empty() {
        cmd.raw_arg(&tail);
    }
    match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("py (code-sbx): cannot start {}: {e}", python.display());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(s: &str) -> PyAction {
        PyAction::Forward(s.to_string())
    }

    #[test]
    fn the_bundled_version_comes_from_the_asset() {
        let (mm, full) = bundled_version();
        assert!(full.starts_with(&mm) && mm.matches('.').count() == 1 && !full.contains('+'), "{mm} {full}");
    }

    #[test]
    fn forwards_verbatim_without_a_selector() {
        assert_eq!(decide_py(""), fwd(""));
        assert_eq!(decide_py("--version"), fwd("--version"));
        assert_eq!(decide_py("-V"), fwd("-V"));
        assert_eq!(decide_py(r#"-c "print(1)""#), fwd(r#"-c "print(1)""#));
        assert_eq!(decide_py(r#"-m pip   list"#), fwd(r#"-m pip   list"#));
        assert_eq!(decide_py(r#""C:\a b\s.py" x "y z""#), fwd(r#""C:\a b\s.py" x "y z""#));
        assert_eq!(decide_py("-u script.py -3"), fwd("-u script.py -3"));
    }

    #[test]
    fn the_matching_selector_is_removed_and_the_rest_forwarded() {
        let (mm, _) = bundled_version();
        assert_eq!(decide_py("-3"), fwd(""));
        assert_eq!(decide_py("-3 --version"), fwd("--version"));
        assert_eq!(decide_py(&format!("-{mm} -c  \"print(1)\"")), fwd("-c  \"print(1)\""));
        assert_eq!(decide_py("-3-64 s.py"), fwd("s.py"));
        assert_eq!(decide_py(&format!("-{mm}-64 -m venv x")), fwd("-m venv x"));
        assert_eq!(decide_py("  -3\t-V"), fwd("-V"));
    }

    #[test]
    fn other_selectors_are_refused_with_a_message() {
        let (mm, full) = bundled_version();
        for t in ["-2", "-2.7", "-3.11", "-3.13 -c x", "-3-32", "-3.12.1", "-0", "-0p", "--list", "--list-paths", "-V:3.12", "-4", "-3abc"] {
            let a = decide_py(t);
            let PyAction::Refuse(m) = &a else { panic!("{t}: {a:?}") };
            assert!(m.contains(&mm) && m.contains(&full) && m.contains("py -3"), "{t}: {m}");
        }
        // the dispatch exit code is non-zero
        assert_ne!(REFUSED_EXIT, 0);
    }

    #[test]
    fn python_is_found_relative_to_the_launcher() {
        let p = python_for(Path::new(r"D:\x\dist\tools\link\py.exe")).unwrap();
        assert_eq!(p, Path::new(r"D:\x\dist\tools\python\python.exe"));
    }

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::PYTHON_ASSET as ASSET;
    use crate::drive;
    use crate::env_host_tests::{TmpGuard, project_tmp};
    use crate::join_win32_args;
    use crate::session::{Session, SessionOptions, teardown_problems};

    /// Host test: in a real session the staged `py.exe` prints the sandbox Python version, runs `-c`, passes
    /// the exit code through, forwards quoting verbatim, and refuses other versions; the host is left
    /// unchanged.
    #[test]
    #[ignore = "host: py launcher"]
    fn host_py_launcher_in_a_real_session() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let py_tar = root.join(".tmp").join("m005-cache").join(ASSET.filename);
        assert!(py_tar.is_file(), "offline cache incomplete");
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = project_tmp("m010-py");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let py = dist.join("tools").join("link").join(PY_EXE_NAME);
        assert!(py.is_file(), "py.exe staged");
        let run = |args: &[&str]| -> (u32, String) {
            let mut all = vec![py.to_str().unwrap()];
            all.extend_from_slice(args);
            session.run_command_with_env(&py, &join_win32_args(&all), 60, &[]).unwrap_or_else(|e| panic!("run py {args:?}: {e}"))
        };
        let (mm, full) = bundled_version();
        let (c, o) = run(&["--version"]);
        println!("py --version: {c} {o:?}");
        assert_eq!(c, 0, "{o}");
        assert!(o.contains(&format!("Python {mm}")), "{o}");
        let (c, o) = run(&["-3", "--version"]);
        assert!(c == 0 && o.contains(&format!("Python {full}")), "{c} {o}");
        let (c, o) = run(&[&format!("-{mm}"), "-c", "print(1)"]);
        assert!(c == 0 && o.trim() == "1", "{c} {o:?}");
        let (c, o) = run(&["-c", "print(1)"]);
        assert!(c == 0 && o.trim() == "1", "{c} {o:?}");
        let (c, o) = run(&["-c", "import sys; print(sys.argv[1:]); sys.exit(7)", "a b", "c\"d"]);
        println!("py exit passthrough: {c} {o:?}");
        assert_eq!(c, 7, "{o}");
        assert!(o.contains("'a b'") && o.contains("c\"d"), "{o}");
        let (c, o) = run(&["-3.11", "--version"]);
        assert_eq!(c as i32, REFUSED_EXIT, "{o}");
        assert!(o.contains("not available") && o.contains(&mm), "{o}");
        let (c, _) = run(&["--list"]);
        assert_eq!(c as i32, REFUSED_EXIT);

        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none());
        assert_eq!(drive::letters_in_use(), letters_before);
    }
}
