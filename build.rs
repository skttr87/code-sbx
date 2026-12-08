use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    let script = manifest_dir.join("scripts").join("gen_rsrc.py");
    let brand_toml = manifest_dir.join("branding").join("brand.toml");
    let icon_ico = manifest_dir.join("branding").join("icon.ico");

    println!("cargo:rerun-if-changed={}", script.display());
    println!("cargo:rerun-if-changed={}", brand_toml.display());
    println!("cargo:rerun-if-changed={}", icon_ico.display());

    let venv_python = manifest_dir.join(".venv").join("Scripts").join("python.exe");
    let python = if venv_python.exists() {
        venv_python
    } else {
        PathBuf::from("python")
    };

    let bins = [("code-sbx", "code-sbx.exe")];

    for (bin_name, exe_name) in bins {
        let rsrc_o = out_dir.join(format!("rsrc_{bin_name}.o"));
        let status = Command::new(&python)
            .arg(&script)
            .arg(&rsrc_o)
            .arg(exe_name)
            .status()
            .expect("failed to invoke python for resource generation");

        if !status.success() {
            panic!("gen_rsrc.py exited with status: {status}");
        }

        println!("cargo:rustc-link-arg-bin={bin_name}={}", rsrc_o.display());
    }

    link_bin_with_lld(&out_dir);
}

/// H4 (DLL planting): code-sbx.exe carries a PE load-config directory whose DependentLoadFlags say
/// "System32 only" (`_load_config_used` in src/bin/code_sbx.rs). GNU ld 2.44 cannot point the
/// load-config directory at that symbol, lld can. The self-contained gcc has no collect2, so it runs
/// the first `ld` found on its `-B` prefixes: a hard link (else a copy) of the toolchain's rust-lld
/// named `ld.exe` (lld picks its GNU/MinGW driver from that name). Only the code-sbx bin uses it.
fn link_bin_with_lld(out_dir: &std::path::Path) {
    let sysroot = env::var("RUSTC")
        .ok()
        .and_then(|rustc| Command::new(rustc).args(["--print", "sysroot"]).output().ok())
        .filter(|o| o.status.success())
        .or_else(|| {
            let cargo = PathBuf::from(env::var("CARGO").ok()?);
            Command::new(cargo.with_file_name("rustc")).args(["--print", "sysroot"]).output().ok()
        })
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .expect("rustc --print sysroot failed");
    let target = env::var("TARGET").expect("TARGET");
    let lld = PathBuf::from(sysroot).join("lib").join("rustlib").join(&target).join("bin").join("rust-lld.exe");
    assert!(lld.is_file(), "rust-lld not found at {} (needed for the System32-only DLL load flag)", lld.display());
    let dir = out_dir.join("lld-as-ld");
    std::fs::create_dir_all(&dir).expect("create lld-as-ld");
    let ld = dir.join("ld.exe");
    let _ = std::fs::remove_file(&ld);
    if std::fs::hard_link(&lld, &ld).is_err() {
        std::fs::copy(&lld, &ld).expect("copy rust-lld as ld.exe");
    }
    println!("cargo:rustc-link-arg-bin=code-sbx=-B{}/", dir.display());
    println!("cargo:rustc-link-arg-bin=code-sbx=-Wl,--require-defined=_load_config_used");
    // keep the 2 MiB main-thread stack of the GNU ld build, and a reproducible image (TimeDateStamp 0)
    println!("cargo:rustc-link-arg-bin=code-sbx=-Wl,--stack,2097152");
    println!("cargo:rustc-link-arg-bin=code-sbx=-Wl,--no-insert-timestamp");
}
