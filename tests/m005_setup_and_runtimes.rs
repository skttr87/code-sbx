use std::fs;
use std::path::PathBuf;
use std::process::Command;

use code_sbx::boundary::file_id_128;
use code_sbx::host::cleanup_host;
use code_sbx::logout::run_logout;
use code_sbx::setup::run_setup;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn target_exe(name: &str) -> PathBuf {
    let current = std::env::current_exe().expect("current_exe");
    let deps_dir = current.parent().expect("deps dir");
    let profile_dir = deps_dir.parent().expect("profile dir");
    let cand = profile_dir.join(name);
    if cand.is_file() {
        return cand;
    }
    project_root().join("target").join("release").join(name)
}

struct M005CleanupGuard {
    dist_root: PathBuf,
}

impl Drop for M005CleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_host(&self.dist_root);
        let _ = fs::remove_dir_all(&self.dist_root);
    }
}

#[test]
fn m005_setup_installs_the_runtimes_offline_and_logout_wipes_sandbox_credentials() {
    let root = project_root();
    let cache_dir = root.join(".tmp").join("m005-cache");
    assert!(cache_dir.is_dir(), "expected offline runtime cache at {}", cache_dir.display());

    let dist_root = root.join(".tmp").join("m005_dist_test");
    let _ = fs::remove_dir_all(&dist_root);
    let _guard = M005CleanupGuard { dist_root: dist_root.clone() };
    fs::create_dir_all(&dist_root).unwrap();
    fs::copy(target_exe("code-sbx.exe"), dist_root.join("code-sbx.exe")).expect("copy binary to dist_root");

    // 1. Full `setup` from the verified local cache
    run_setup(&dist_root, Some(&cache_dir), true).expect("run_setup");

    // zero auto-installed extensions
    let ext_entries: Vec<_> = fs::read_dir(dist_root.join("data").join("extensions")).unwrap().collect();
    assert!(ext_entries.is_empty(), "dist\\data\\extensions must start empty");

    // the IDE server stack: our node, the patched reh-web tree and the WebView2 loader
    let tools = dist_root.join("tools");
    assert!(tools.join("node").join("node.exe").is_file(), "node.exe must be installed");
    assert!(tools.join("node").join("LICENSE").is_file(), "node LICENSE must be installed");
    assert!(tools.join("reh").join("out").join("server-main.js").is_file(), "reh server-main.js");
    assert!(tools.join("webview2").join("WebView2Loader.dll").is_file(), "WebView2Loader.dll");
    assert!(tools.join("bin").join("rg.exe").is_file(), "rg.exe must be installed");

    // the desktop VSCodium and the terminal shims are gone from setup
    assert!(!dist_root.join("app").exists(), "no desktop VSCodium is installed any more");
    assert!(!tools.join("git-sbx").exists(), "no shim tree is installed any more");
    let exes: Vec<String> = fs::read_dir(&dist_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_lowercase())
        .filter(|n| n.ends_with(".exe"))
        .collect();
    assert_eq!(exes, ["code-sbx.exe"], "only code-sbx.exe at the dist root");

    // Python 3.12 + python3.exe hardlink + vcruntime140*.dll + pip.ini
    let py_dir = tools.join("python");
    let py_exe = py_dir.join("python.exe");
    let py3_exe = py_dir.join("python3.exe");
    assert!(py_exe.is_file() && py3_exe.is_file());
    assert_eq!(file_id_128(&py_exe).unwrap(), file_id_128(&py3_exe).unwrap());
    assert!(py_dir.join("vcruntime140.dll").is_file());
    assert!(py_dir.join("vcruntime140_1.dll").is_file());
    assert!(py_dir.join("pip.ini").is_file());

    // MinGit and rg run on the host (version only)
    let git = Command::new(tools.join("git").join("cmd").join("git.exe")).arg("--version").output().expect("git");
    assert!(git.status.success() && String::from_utf8_lossy(&git.stdout).contains("git version"));
    let rg = Command::new(tools.join("bin").join("rg.exe")).arg("--version").output().expect("rg");
    assert!(rg.status.success() && String::from_utf8_lossy(&rg.stdout).contains("ripgrep"));

    // 2. Default `logout` wipes sandbox credentials only (profile of the IDE session and the old home)
    let new_cred = dist_root.join("data").join("sandbox-home").join(".claude").join(".credentials.json");
    let old_cred = dist_root.join("data").join("home").join(".claude").join(".credentials.json");
    let server_state = dist_root
        .join("data")
        .join("sandbox-home")
        .join("ide-server")
        .join("user-data")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    for f in [&new_cred, &old_cred, &server_state] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, r#"{"accessToken":"secret"}"#).unwrap();
    }
    // run_logout takes the session lock (M011 L4): this test fails while a code-sbx session runs in the same
    // Windows session on this PC (close it first)
    run_logout(&dist_root, false).expect("run_logout");
    for f in [&new_cred, &old_cred, &server_state] {
        assert!(!f.exists(), "logout must remove {}", f.display());
    }
}
