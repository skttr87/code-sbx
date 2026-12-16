use std::fs;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::CreateHardLinkW;

use crate::acl::stamp_dist_acls;
use crate::config::SandboxConfig;
use crate::download::{
    MINGIT_ASSET, NODE_ASSET, NODE_LICENSE_ASSET, NPM_ASSET, PYTHON_ASSET, REH_ASSET, RIPGREP_ASSET, RuntimeAsset,
    WEBVIEW2_ASSET, WEBVIEW2_LOADER_SHA256, download_verified, extract_verified, sha256_file,
    verify_sha256,
};
use crate::reh_patch::{apply_reh_patches, verify_webview_pre_files};
use crate::host::{ConsentMode, ensure_host_consent_and_register};
use crate::{last_win32_error, to_wide};

fn to_forward_slashes(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.replace('\\', "/")
}

fn create_hardlink(link_path: &Path, existing_target: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", parent.display()))?;
    }
    if link_path.exists() {
        fs::remove_file(link_path)
            .map_err(|e| format!("remove_file(`{}`) failed: {e}", link_path.display()))?;
    }
    let link_w = to_wide(&link_path.to_string_lossy());
    let target_w = to_wide(&existing_target.to_string_lossy());
    let ok = unsafe { CreateHardLinkW(link_w.as_ptr(), target_w.as_ptr(), std::ptr::null()) };
    if ok == 0 {
        return Err(format!(
            "CreateHardLinkW(`{}` -> `{}`) failed: {}",
            link_path.display(),
            existing_target.display(),
            last_win32_error()
        ));
    }
    Ok(())
}

pub fn print_upstream_notice() {
    println!("========================================================================");
    println!("code-sbx Runtime Setup — Upstream Components & Licences");
    println!("========================================================================");
    println!("Components are downloaded from their upstream publishers under their own");
    println!("licences; code-sbx does not bundle or redistribute them:");
    println!("  - {} {} ({})", PYTHON_ASSET.name, PYTHON_ASSET.version, PYTHON_ASSET.license);
    println!("  - {} {} ({})", MINGIT_ASSET.name, MINGIT_ASSET.version, MINGIT_ASSET.license);
    println!("  - {} {} ({})", RIPGREP_ASSET.name, RIPGREP_ASSET.version, RIPGREP_ASSET.license);
    println!("  - {} {} ({})", NODE_ASSET.name, NODE_ASSET.version, NODE_ASSET.license);
    println!(
        "  - {} {} ({}), installed as tools\\node\\LICENSE",
        NODE_LICENSE_ASSET.name, NODE_LICENSE_ASSET.version, NODE_LICENSE_ASSET.license
    );
    println!("  - {} {} ({})", NPM_ASSET.name, NPM_ASSET.version, NPM_ASSET.license);
    println!("  - {} {} ({})", REH_ASSET.name, REH_ASSET.version, REH_ASSET.license);
    println!("  - {} {} ({})", WEBVIEW2_ASSET.name, WEBVIEW2_ASSET.version, WEBVIEW2_ASSET.license);
    println!();
    println!("Licences and sources: THIRD_PARTY_NOTICES.txt in this folder.");
    println!("Note: Git for Windows (MinGit) is licensed under the GNU GPLv2.");
    println!("Zero third-party extensions are installed by code-sbx; the stock Open VSX");
    println!("configuration of the VSCodium server is left intact.");
    println!("========================================================================");
}

fn resolve_or_download(
    asset: &RuntimeAsset,
    cache_dir: Option<&Path>,
    default_cache_dir: &Path,
) -> Result<PathBuf, String> {
    if !asset.is_pinned() {
        return Err(format!(
            "{} {}: pin missing (no SHA-256 recorded); refusing this component",
            asset.name, asset.version
        ));
    }
    if let Some(dir) = cache_dir {
        let candidate = dir.join(asset.filename);
        if candidate.is_file() {
            verify_sha256(&candidate, asset.sha256)?;
            return Ok(candidate);
        }
    }
    let target = default_cache_dir.join(asset.filename);
    if target.is_file() && verify_sha256(&target, asset.sha256).is_ok() {
        return Ok(target);
    }
    println!("Downloading {} ({})...", asset.name, asset.filename);
    download_verified(asset.url, &target, asset.sha256, asset.name.split(" (").next().unwrap_or(asset.name))?;
    Ok(target)
}

/// The product-owned `Lib\sitecustomize.py` of the bundled Python (M005: 0o700 temp folders; M011 6b:
/// multiprocessing pipe names under `LOCAL\`). Read-only for the sandbox (tools\ is RX), applies in venvs too.
pub const SITECUSTOMIZE_PY: &str = include_str!("../assets/sitecustomize.py");

/// Write `<python>\Lib\sitecustomize.py` unless it already holds exactly [`SITECUSTOMIZE_PY`]; then read it back.
/// Called by setup and at every launch (so an existing install gets the current file). Returns whether it was
/// (re)written. `Ok(false)` without writing when there is no `Lib` folder (Python not installed).
pub fn stage_sitecustomize(python_dir: &Path) -> Result<bool, String> {
    let lib = python_dir.join("Lib");
    if !lib.is_dir() {
        return Ok(false);
    }
    let p = lib.join("sitecustomize.py");
    if fs::read(&p).is_ok_and(|b| b == SITECUSTOMIZE_PY.as_bytes()) {
        return Ok(false);
    }
    fs::write(&p, SITECUSTOMIZE_PY).map_err(|e| format!("write(`{}`) failed: {e}", p.display()))?;
    if fs::read(&p).map_err(|e| format!("read back `{}`: {e}", p.display()))? != SITECUSTOMIZE_PY.as_bytes() {
        return Err(format!("`{}` differs after writing it", p.display()));
    }
    Ok(true)
}

pub(crate) fn install_python(dist_root: &Path, archive: &Path) -> Result<(), String> {
    let tools_dir = dist_root.join("tools");
    let staging_root = tools_dir.join(".staging").join("python_extract");
    if staging_root.exists() {
        fs::remove_dir_all(&staging_root)
            .map_err(|e| format!("clean(`{}`) failed: {e}", staging_root.display()))?;
    }

    extract_verified(archive, PYTHON_ASSET.sha256, &staging_root)?;

    let extracted_py = if staging_root.join("python").join("python.exe").is_file() {
        staging_root.join("python")
    } else if staging_root.join("python.exe").is_file() {
        staging_root.clone()
    } else {
        let _ = fs::remove_dir_all(&staging_root);
        return Err("python-build-standalone archive missing python.exe".to_string());
    };

    // Verify vcruntime140.dll & vcruntime140_1.dll shipped by upstream.
    for dll in ["vcruntime140.dll", "vcruntime140_1.dll"] {
        if !extracted_py.join(dll).is_file() {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(format!("Python runtime missing upstream `{dll}`"));
        }
    }

    // Create python3.exe hardlinks (both root interpreter and venv nt launcher stub)
    // and write pip.ini inside staging (already under tools\ RX inheritance).
    create_hardlink(&extracted_py.join("python3.exe"), &extracted_py.join("python.exe"))?;
    let venv_nt_dir = extracted_py
        .join("Lib")
        .join("venv")
        .join("scripts")
        .join("nt");
    if venv_nt_dir.join("python.exe").is_file() {
        create_hardlink(
            &venv_nt_dir.join("python3.exe"),
            &venv_nt_dir.join("python.exe"),
        )?;
    }
    let pip_ini = "[global]\nrequire-virtualenv = true\nprefer-binary = true\n\n[install]\nuser = false\n";
    fs::write(extracted_py.join("pip.ini"), pip_ini)
        .map_err(|e| format!("write(pip.ini) failed: {e}"))?;

    // product-owned Lib\sitecustomize.py (0o700 temp folders, multiprocessing pipes under LOCAL\)
    stage_sitecustomize(&extracted_py)?;

    replace_dir(&extracted_py, &tools_dir.join("python"))?;
    let _ = fs::remove_dir_all(&staging_root);
    Ok(())
}

fn install_mingit(dist_root: &Path, archive: &Path) -> Result<(), String> {
    install_mingit_core(dist_root, archive)?;
    let hooks_empty = dist_root.join("tools").join("git-hooks-empty");
    fs::create_dir_all(&hooks_empty)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", hooks_empty.display()))?;
    Ok(())
}

/// Verify the archive hash, extract the busybox MinGit to `tools\git` and create the runtime
/// `ucrt64\bin\sh.exe` (a byte copy of busybox.exe, never bundled; S24).
pub(crate) fn install_mingit_core(dist_root: &Path, archive: &Path) -> Result<(), String> {
    let tools_dir = dist_root.join("tools");
    let staging_root = tools_dir.join(".staging").join("git_extract");
    if staging_root.exists() {
        fs::remove_dir_all(&staging_root)
            .map_err(|e| format!("clean(`{}`) failed: {e}", staging_root.display()))?;
    }

    extract_verified(archive, MINGIT_ASSET.sha256, &staging_root)?;

    let extracted_git = if staging_root.join("cmd").join("git.exe").is_file() {
        staging_root.clone()
    } else {
        let _ = fs::remove_dir_all(&staging_root);
        return Err("MinGit archive missing cmd\\git.exe".to_string());
    };

    let etc_dir = extracted_git.join("etc");
    fs::create_dir_all(&etc_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", etc_dir.display()))?;
    let fwd_dist = to_forward_slashes(dist_root);
    let gitconfig = format!(
        "[safe]\n\tdirectory = {fwd_dist}/workspace/*\n[core]\n\tsyscache = true\n\tsymlinks = false\n"
    );
    fs::write(etc_dir.join("gitconfig"), gitconfig)
        .map_err(|e| format!("write(etc\\gitconfig) failed: {e}"))?;

    let ucrt_bin = extracted_git.join("ucrt64").join("bin");
    let busybox = ucrt_bin.join("busybox.exe");
    if !busybox.is_file() {
        let _ = fs::remove_dir_all(&staging_root);
        return Err("MinGit busybox archive missing ucrt64\\bin\\busybox.exe".to_string());
    }
    let sh = ucrt_bin.join("sh.exe");
    fs::copy(&busybox, &sh)
        .map_err(|e| format!("copy(busybox.exe -> sh.exe) failed: {e}"))?;
    let (h_busybox, h_sh) = (sha256_file(&busybox)?, sha256_file(&sh)?);
    if h_busybox != h_sh {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(format!(
            "sh.exe SHA-256 `{h_sh}` differs from busybox.exe `{h_busybox}`"
        ));
    }

    replace_dir(&extracted_git, &tools_dir.join("git"))
}

fn find_file_recursive(dir: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.filter_map(|e| e.ok()) {
        let p = entry.path();
        if p.is_file() && entry.file_name().to_string_lossy().eq_ignore_ascii_case(target_name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file_recursive(&p, target_name) {
                return Some(found);
            }
        }
    }
    None
}

fn install_ripgrep(dist_root: &Path, archive: &Path) -> Result<(), String> {
    let tools_dir = dist_root.join("tools");
    let staging_root = tools_dir.join(".staging").join("rg_extract");
    if staging_root.exists() {
        fs::remove_dir_all(&staging_root)
            .map_err(|e| format!("clean(`{}`) failed: {e}", staging_root.display()))?;
    }

    extract_verified(archive, RIPGREP_ASSET.sha256, &staging_root)?;

    let rg_src = find_file_recursive(&staging_root, "rg.exe")
        .ok_or_else(|| "ripgrep archive missing rg.exe".to_string())?;
    let bin_dir = tools_dir.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", bin_dir.display()))?;
    let rg_dst = bin_dir.join("rg.exe");
    if rg_dst.exists() {
        let _ = fs::remove_file(&rg_dst);
    }
    fs::rename(&rg_src, &rg_dst)
        .map_err(|e| format!("rename(`{}` -> `{}`) failed: {e}", rg_src.display(), rg_dst.display()))?;
    let _ = fs::remove_dir_all(&staging_root);
    Ok(())
}

fn fresh_staging(dist_root: &Path, name: &str) -> Result<PathBuf, String> {
    let staging = dist_root.join("tools").join(".staging").join(name);
    if staging.exists() {
        fs::remove_dir_all(&staging)
            .map_err(|e| format!("clean(`{}`) failed: {e}", staging.display()))?;
    }
    fs::create_dir_all(&staging)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", staging.display()))?;
    Ok(staging)
}

fn replace_dir(staged: &Path, target: &Path) -> Result<(), String> {
    replace_dir_with(staged, target, |a, b| fs::rename(a, b))
}

/// Swap `staged` into `target` without a moment where neither exists: the old folder is renamed to
/// `<name>.old-<n>`, the staged one is renamed into place, then the old one is deleted. If the second
/// rename fails the old folder is renamed back. `rename` is injectable for the rollback test.
fn replace_dir_with(
    staged: &Path,
    target: &Path,
    rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let mut old = None;
    if target.exists() {
        let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut n = 0u32;
        let dst = loop {
            let p = target.with_file_name(format!("{name}.old-{n}"));
            if !p.exists() {
                break p;
            }
            n += 1;
        };
        rename(target, &dst).map_err(|e| {
            format!("rename(`{}` -> `{}`) failed: {e}", target.display(), dst.display())
        })?;
        old = Some(dst);
    }
    if let Err(e) = rename(staged, target) {
        let back = match &old {
            Some(o) => match rename(o, target) {
                Ok(()) => String::new(),
                Err(e2) => format!("; the old folder stays at `{}` ({e2})", o.display()),
            },
            None => String::new(),
        };
        return Err(format!("rename(`{}` -> `{}`) failed: {e}{back}", staged.display(), target.display()));
    }
    if let Some(o) = old {
        // best effort: a leftover `.old-<n>` only costs disk space (the next setup picks a free number)
        let _ = fs::remove_dir_all(&o);
    }
    Ok(())
}

/// Setup changes `tools\` and the host ACLs: refuse while a session runs.
fn lock_for_setup() -> Result<crate::session::SessionLock, String> {
    crate::session::SessionLock::acquire().map_err(|e| {
        if e == crate::session::ALREADY_RUNNING {
            "code-sbx is running: close the code-sbx window first, then run setup again".to_string()
        } else {
            e
        }
    })
}

/// Install our pinned `node.exe` to `tools\node\` (H10). `tools\` already carries the sandbox RX
/// ACE with (OI|CI), so the new folder inherits it. The pinned Node `LICENSE` is installed next
/// to `node.exe` as `tools\node\LICENSE` (hash-checked before and after the copy).
pub(crate) fn install_node(
    dist_root: &Path,
    node_exe: &Path,
    license: &Path,
) -> Result<(), String> {
    verify_sha256(node_exe, NODE_ASSET.sha256)?;
    verify_sha256(license, NODE_LICENSE_ASSET.sha256)?;
    let staged = fresh_staging(dist_root, "node")?;
    let dst = staged.join("node.exe");
    fs::copy(node_exe, &dst).map_err(|e| format!("copy(node.exe) failed: {e}"))?;
    verify_sha256(&dst, NODE_ASSET.sha256)?;
    let lic_dst = staged.join("LICENSE");
    fs::copy(license, &lic_dst).map_err(|e| format!("copy(node LICENSE) failed: {e}"))?;
    verify_sha256(&lic_dst, NODE_LICENSE_ASSET.sha256)?;
    replace_dir(&staged, &dist_root.join("tools").join("node"))
}

/// Verify the npm tarball, extract it and install its `package\` folder as `tools\npm\` (M022 1b). The folder
/// inherits the sandbox RX grant of `tools\`; the sandbox never writes there (npm's cache and prefix live on the
/// workspace drive). Nothing is changed when the tarball is wrong or lacks `bin\npm-cli.js` / `bin\npx-cli.js`.
pub(crate) fn install_npm(dist_root: &Path, archive: &Path) -> Result<(), String> {
    install_npm_pinned(dist_root, archive, NPM_ASSET.sha256)
}

fn install_npm_pinned(dist_root: &Path, archive: &Path, sha256: &str) -> Result<(), String> {
    let staged = fresh_staging(dist_root, "npm_extract")?;
    let result = extract_verified(archive, sha256, &staged).and_then(|()| {
        let pkg = staged.join("package");
        for cli in ["npm-cli.js", "npx-cli.js"] {
            if !pkg.join("bin").join(cli).is_file() {
                return Err(format!("npm archive missing package\\bin\\{cli}"));
            }
        }
        Ok(pkg)
    });
    let pkg = match result {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&staged);
            return Err(e);
        }
    };
    let r = replace_dir(&pkg, &dist_root.join("tools").join("npm"));
    let _ = fs::remove_dir_all(&staged);
    r
}

/// Verify, extract and patch the reh-web tree into `tools\reh\` (H11). Fails closed: the tree is
/// only moved into place after every pinned patch and the three `pre\` pins verified.
pub(crate) fn install_reh(dist_root: &Path, archive: &Path) -> Result<(), String> {
    let staged = fresh_staging(dist_root, "reh")?;
    let result = (|| -> Result<(), String> {
        extract_verified(archive, REH_ASSET.sha256, &staged)?;
        if !staged.join("out").join("server-main.js").is_file() {
            return Err("reh-web archive missing out\\server-main.js".to_string());
        }
        // The bundled upstream node.exe is never used (our own build runs the server).
        let upstream_node = staged.join("node.exe");
        if upstream_node.exists() {
            fs::remove_file(&upstream_node)
                .map_err(|e| format!("remove(reh node.exe) failed: {e}"))?;
        }
        apply_reh_patches(&staged)?;
        verify_webview_pre_files(&staged)
    })();
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&staged);
        return Err(e);
    }
    replace_dir(&staged, &dist_root.join("tools").join("reh"))
}

/// Extract only `build\native\x64\WebView2Loader.dll` and its licence from the NuGet package to
/// `tools\webview2\` (H15). The window side needs no sandbox grant (inherited RX is harmless).
pub(crate) fn install_webview2_loader(dist_root: &Path, nupkg: &Path) -> Result<(), String> {
    let pkg_stage = fresh_staging(dist_root, "webview2_pkg")?;
    let out_stage = fresh_staging(dist_root, "webview2")?;
    let result = (|| -> Result<(), String> {
        extract_verified(nupkg, WEBVIEW2_ASSET.sha256, &pkg_stage)?;
        let native = pkg_stage.join("build").join("native").join("x64");
        let dll = native.join("WebView2Loader.dll");
        verify_sha256(&dll, WEBVIEW2_LOADER_SHA256)?;
        fs::copy(&dll, out_stage.join("WebView2Loader.dll"))
            .map_err(|e| format!("copy(WebView2Loader.dll) failed: {e}"))?;
        fs::copy(pkg_stage.join("LICENSE.txt"),out_stage.join("LICENSE.txt"))
            .map_err(|e| format!("copy(WebView2 LICENSE.txt) failed: {e}"))?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&pkg_stage);
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&out_stage);
        return Err(e);
    }
    replace_dir(&out_stage, &dist_root.join("tools").join("webview2"))
}

/// Run `code-sbx.exe setup [--cache-dir <dir>]`.
pub fn run_setup(
    dist_root: &Path,
    cache_dir: Option<&Path>,
    accept_host_changes: bool,
) -> Result<(), String> {
    let _lock = lock_for_setup()?;
    crate::install_loc::enforce_install_location(dist_root)?;
    print_upstream_notice();

    let consent = if accept_host_changes {
        ConsentMode::AcceptHostChanges
    } else {
        ConsentMode::Interactive
    };
    let ac_sid = ensure_host_consent_and_register(dist_root, consent)?;

    // CRITICAL NTFS INHERITANCE ORDER:
    // Stamp dist\tools\ (and dist\app\, dist\workspace\, dist\data\)
    // BEFORE extracting archives into dist\tools\.staging\ so every extracted file
    // inherits CodeSbx.Cmd: RX (OI|CI) automatically.
    stamp_dist_acls(dist_root, &ac_sid)?;

    let tools_staging = dist_root.join("tools").join(".staging");
    fs::create_dir_all(&tools_staging)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", tools_staging.display()))?;

    let default_cache = dist_root.join(".cache");
    let py_tar = resolve_or_download(&PYTHON_ASSET, cache_dir, &default_cache)?;
    let git_zip = resolve_or_download(&MINGIT_ASSET, cache_dir, &default_cache)?;
    let rg_zip = resolve_or_download(&RIPGREP_ASSET, cache_dir, &default_cache)?;
    let node_exe = resolve_or_download(&NODE_ASSET, cache_dir, &default_cache)?;
    let node_license = resolve_or_download(&NODE_LICENSE_ASSET, cache_dir, &default_cache)?;
    let npm_tgz = resolve_or_download(&NPM_ASSET, cache_dir, &default_cache)?;
    let reh_tgz = resolve_or_download(&REH_ASSET, cache_dir, &default_cache)?;
    let wv2_pkg = resolve_or_download(&WEBVIEW2_ASSET, cache_dir, &default_cache)?;

    println!("setup: extracting Python ...");
    install_python(dist_root, &py_tar)?;
    println!("setup: extracting MinGit ...");
    install_mingit(dist_root, &git_zip)?;
    println!("setup: extracting ripgrep ...");
    install_ripgrep(dist_root, &rg_zip)?;
    println!("setup: installing Node ...");
    install_node(dist_root, &node_exe, &node_license)?;
    println!("setup: extracting npm ...");
    install_npm(dist_root, &npm_tgz)?;
    println!("setup: extracting and patching IDE server ...");
    install_reh(dist_root, &reh_tgz)?;
    println!("setup: extracting WebView2 loader ...");
    install_webview2_loader(dist_root, &wv2_pkg)?;

    let _ = fs::remove_dir_all(&tools_staging);

    let ext_dir = dist_root.join("data").join("extensions");
    fs::create_dir_all(&ext_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", ext_dir.display()))?;

    let base_toml = dist_root.join("sandbox.toml");
    SandboxConfig::ensure_default_config(&base_toml)
        .map_err(|e| format!("ensure_default_config failed: {e}"))?;
    let local_toml = dist_root.join("sandbox.local.toml");
    // a malformed sandbox.toml stops setup here
    SandboxConfig::load_with_local_override(&base_toml, Some(&local_toml))?;

    let readme_dst = dist_root.join("README.md");
    if !readme_dst.exists() {
        let _ = fs::write(&readme_dst, include_str!("../assets/README.md"));
    }
    let brand_dir = dist_root.join("branding");
    let _ = fs::create_dir_all(&brand_dir);
    let svg_dst = brand_dir.join("icon.svg");
    if !svg_dst.exists() {
        let _ = fs::write(&svg_dst, include_str!("../branding/icon.svg"));
    }

    stamp_dist_acls(dist_root, &ac_sid)?;
    println!("Setup finished. You can now open code-sbx.exe.");
    Ok(())
}

#[cfg(test)]
mod ide_component_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(tag: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::current_dir().unwrap().join(".tmp").join(format!("setup-ide-{tag}-{n}"));
        fs::create_dir_all(p.join("tools")).unwrap();
        p
    }

    #[test]
    fn setup_refuses_while_a_session_holds_the_lock() {
        let _g = crate::session::session_lock_test_guard();
        let held = crate::session::SessionLock::acquire().expect("lock");
        let err = lock_for_setup().err().expect("refused");
        assert!(err.contains("close the code-sbx window first"), "{err}");
        drop(held);
        assert!(lock_for_setup().is_ok());
    }

    #[test]
    fn replace_dir_swaps_and_rolls_back() {
        let d = tmp("swap");
        let (staged, target) = (d.join("new"), d.join("tools").join("reh"));
        fs::create_dir_all(&staged).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(staged.join("f"), "new").unwrap();
        fs::write(target.join("f"), "old").unwrap();
        // the second rename fails: the old folder is back, the staged one is untouched
        let calls = std::cell::Cell::new(0);
        let err = replace_dir_with(&staged, &target, |a, b| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 { Err(std::io::Error::other("injected")) } else { fs::rename(a, b) }
        })
        .unwrap_err();
        assert!(err.contains("injected"), "{err}");
        assert_eq!(fs::read_to_string(target.join("f")).unwrap(), "old");
        assert!(staged.join("f").exists());
        assert!(!d.join("tools").join("reh.old-0").exists());
        // the normal swap: the new content is in place and the old folder is gone
        replace_dir(&staged, &target).unwrap();
        assert_eq!(fs::read_to_string(target.join("f")).unwrap(), "new");
        assert!(!staged.exists() && !d.join("tools").join("reh.old-0").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sitecustomize_is_staged_checked_and_replaced_when_changed() {
        let d = tmp("site");
        let py = d.join("tools").join("python");
        assert!(!stage_sitecustomize(&py).unwrap(), "no Python installed: nothing written");
        fs::create_dir_all(py.join("Lib")).unwrap();
        let p = py.join("Lib").join("sitecustomize.py");
        assert!(stage_sitecustomize(&py).unwrap());
        assert_eq!(fs::read(&p).unwrap(), SITECUSTOMIZE_PY.as_bytes());
        assert!(!stage_sitecustomize(&py).unwrap(), "unchanged: not rewritten");
        // an older or edited file is replaced (the M005 file had only the mkdir part)
        fs::write(&p, "import nt\n").unwrap();
        assert!(stage_sitecustomize(&py).unwrap());
        assert_eq!(fs::read(&p).unwrap(), SITECUSTOMIZE_PY.as_bytes());
        assert!(SITECUSTOMIZE_PY.contains("_codesbx_mkdir") && SITECUSTOMIZE_PY.contains("LOCAL\\\\"));
        let _ = fs::remove_dir_all(&d);
    }

    /// The patch with the project's own Python on the host (skipped without the project .venv): the AF_PIPE
    /// address moves under LOCAL\, other families are unchanged, a real multiprocessing Pipe still works.
    #[test]
    fn sitecustomize_moves_multiprocessing_pipes_under_local() {
        let py = Path::new(env!("CARGO_MANIFEST_DIR")).join(r".venv\Scripts\python.exe");
        if !py.is_file() {
            eprintln!("SKIP: project .venv missing");
            return;
        }
        let d = tmp("site-run");
        let site = d.join("sitecustomize.py");
        fs::write(&site, SITECUSTOMIZE_PY).unwrap();
        let code = format!(
            "exec(compile(open(r'{}').read(), 'sitecustomize', 'exec'))\n\
             import multiprocessing.connection as c\n\
             print(c.arbitrary_address('AF_PIPE'))\n\
             print(c.arbitrary_address('AF_INET'))\n\
             a, b = c.Pipe()\n\
             a.send('ping')\n\
             print(b.recv())\n",
            site.display()
        );
        let out = std::process::Command::new(&py).args(["-I", "-c", &code]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let _ = fs::remove_dir_all(&d);
        assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with(r"\\.\pipe\LOCAL\pyc-"), "{text}");
        assert_eq!(lines[1], "('localhost', 0)", "{text}");
        assert_eq!(lines[2], "ping", "{text}");
    }

    #[test]
    fn missing_pin_refuses_component() {
        let a = RuntimeAsset {
            name: "X",
            version: "1",
            filename: "x.bin",
            url: "https://example.invalid/x.bin",
            sha256: crate::download::PIN_MISSING,
            license: "n/a",
        };
        let d = tmp("pin");
        let err = resolve_or_download(&a, None, &d).unwrap_err();
        assert!(err.contains("pin missing"), "{err}");
        for pinned in [&NODE_ASSET, &NODE_LICENSE_ASSET, &NPM_ASSET, &REH_ASSET, &WEBVIEW2_ASSET] {
            assert!(pinned.is_pinned(), "{}", pinned.name);
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// Tiny gzip tar with the npm layout (`package\bin\...`), made with the system tar like setup extracts it.
    fn fake_npm_tgz(d: &Path, with_npx: bool) -> PathBuf {
        let src = d.join("src-pkg");
        let bin = src.join("package").join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("npm-cli.js"), "//npm").unwrap();
        if with_npx {
            fs::write(bin.join("npx-cli.js"), "//npx").unwrap();
        }
        fs::write(src.join("package").join("package.json"), "{\"version\":\"0.0.0\"}").unwrap();
        let tgz = d.join("npm-fake.tgz");
        let out = std::process::Command::new(crate::system32_dir().join("tar.exe"))
            .arg("-czf").arg(&tgz).arg("-C").arg(&src).arg("package").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        tgz
    }

    #[test]
    fn npm_tarball_package_folder_becomes_tools_npm() {
        let d = tmp("npm");
        let tgz = fake_npm_tgz(&d, true);
        let sha = crate::download::sha256_file(&tgz).unwrap();
        install_npm_pinned(&d, &tgz, &sha).unwrap();
        let npm = d.join("tools").join("npm");
        assert_eq!(fs::read_to_string(npm.join("bin").join("npm-cli.js")).unwrap(), "//npm");
        assert!(npm.join("bin").join("npx-cli.js").is_file() && npm.join("package.json").is_file());
        assert!(!d.join("tools").join(".staging").join("npm_extract").exists(), "staging cleaned");
        // a second install replaces the folder (old content gone)
        fs::write(npm.join("old.txt"), "x").unwrap();
        install_npm_pinned(&d, &tgz, &sha).unwrap();
        assert!(!npm.join("old.txt").exists() && npm.join("bin").join("npm-cli.js").is_file());
        assert!(!d.join("tools").join("npm.old-0").exists());
        // a wrong hash and an archive without npx-cli.js change nothing
        let err = install_npm_pinned(&d, &tgz, &"0".repeat(64)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        let d2 = tmp("npm-bad");
        let bad = fake_npm_tgz(&d2, false);
        let bad_sha = crate::download::sha256_file(&bad).unwrap();
        let err = install_npm_pinned(&d2, &bad, &bad_sha).unwrap_err();
        assert!(err.contains("npx-cli.js"), "{err}");
        assert!(!d2.join("tools").join("npm").exists());
        assert!(NPM_ASSET.is_pinned() && NPM_ASSET.url.ends_with(".tgz") && NPM_ASSET.filename == "npm-12.2.3.tgz");
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn wrong_hash_inputs_are_refused() {
        let d = tmp("bad");
        let bad = d.join("bad.bin");
        fs::write(&bad, b"not the pinned bytes").unwrap();
        assert!(install_node(&d, &bad, &bad).unwrap_err().contains("SHA-256 mismatch"));
        assert!(install_reh(&d, &bad).unwrap_err().contains("SHA-256 mismatch"));
        assert!(install_webview2_loader(&d, &bad).unwrap_err().contains("SHA-256 mismatch"));
        assert!(!d.join("tools").join("node").exists());
        assert!(!d.join("tools").join("reh").exists());
        let _ = fs::remove_dir_all(&d);
    }

    /// Offline end-to-end with the local spike copies (skipped when absent).
    #[test]
    fn installs_from_local_spike_files() {
        let cwd = std::env::current_dir().unwrap();
        let node = cwd.join(".tmp").join("s15n").join("dl-codesbx2").join("node.exe");
        let nupkg = cwd.join(".tmp").join("s15n").join("dl").join(WEBVIEW2_ASSET.filename);
        let reh = cwd.join(".tmp").join("s10").join("download").join(REH_ASSET.filename);
        if !(node.is_file() && nupkg.is_file() && reh.is_file()) {
            eprintln!("SKIP installs_from_local_spike_files: local spike inputs missing");
            return;
        }
        let d = tmp("ok");
        let lic = cwd.join(".tmp").join("m005-cache").join(NODE_LICENSE_ASSET.filename);
        if lic.is_file() {
            install_node(&d, &node, &lic).unwrap();
            let l = d.join("tools").join("node").join("LICENSE");
            verify_sha256(&l, NODE_LICENSE_ASSET.sha256).unwrap();
        } else {
            eprintln!("SKIP node LICENSE part: cache file missing");
            return;
        }
        assert!(d.join("tools").join("node").join("node.exe").is_file());
        install_webview2_loader(&d, &nupkg).unwrap();
        let wv = d.join("tools").join("webview2");
        verify_sha256(&wv.join("WebView2Loader.dll"), WEBVIEW2_LOADER_SHA256).unwrap();
        assert!(wv.join("LICENSE.txt").is_file());
        assert!(!wv.join("WebView2Loader.dll.lib").exists());
        install_reh(&d, &reh).unwrap();
        let r = d.join("tools").join("reh");
        assert!(r.join("out").join("server-main.js").is_file());
        assert!(!r.join("node.exe").exists());
        for f in ["index.html", "fake.html", "service-worker.js"] {
            assert!(r.join("out/vs/workbench/contrib/webview/browser/pre".replace('/', "\\")).join(f).is_file());
        }
        let _ = fs::remove_dir_all(&d);
    }
}
