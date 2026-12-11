use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use code_sbx::host::cleanup_host;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_host(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct WorkDirGuard(PathBuf);

impl Drop for WorkDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_built_exe(name: &str) -> PathBuf {
    let cur = std::env::current_exe().expect("current_exe");
    let deps_dir = cur.parent().expect("deps dir");
    let target_dir = deps_dir.parent().expect("target profile dir");
    let candidate = target_dir.join(name);
    if candidate.is_file() {
        return candidate;
    }
    // the test exe may live outside target\debug (separate build dir): use the fresh debug build
    let dbg = project_root().join("target").join("debug").join(name);
    if dbg.is_file() {
        return dbg;
    }
    let rel = project_root().join("target").join("release").join(name);
    if rel.is_file() {
        return rel;
    }
    panic!("could not locate built binary `{name}` in `{}`", target_dir.display());
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create_dir_all");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else {
            fs::copy(&p, &target).expect("copy file");
        }
    }
}

#[test]
fn m006_selftest_default_and_host_e2e() {
    let root = project_root();
    let cache_dir = root.join(".tmp").join("m005-cache");
    assert!(
        cache_dir.is_dir(),
        "expected offline runtime cache at `{}`",
        cache_dir.display()
    );

    let dist_root = root.join(".tmp").join("m006_dist_test");
    if dist_root.exists() {
        let _ = cleanup_host(&dist_root);
        let _ = fs::remove_dir_all(&dist_root);
    }
    fs::create_dir_all(&dist_root).expect("create dist_root");
    let _guard = DirCleanupGuard(dist_root.clone());

    for bin in ["code-sbx.exe"] {
        let src = find_built_exe(bin);
        fs::copy(&src, dist_root.join(bin)).expect("copy bin into dist_root");
    }

    let exe = dist_root.join("code-sbx.exe");
    let setup_out = Command::new(&exe)
        .args([
            "setup",
            "--cache-dir",
            &cache_dir.to_string_lossy(),
            "--accept-host-changes",
        ])
        .output()
        .expect("run setup");
    assert!(
        setup_out.status.success(),
        "setup failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&setup_out.stdout),
        String::from_utf8_lossy(&setup_out.stderr)
    );
    assert!(
        dist_root.join("README.md").is_file(),
        "setup should stage README.md"
    );

    // 1. Default self-test (7 checks, nothing outside the code-sbx folder changes)
    let st_out = Command::new(&exe)
        .arg("self-test")
        .output()
        .expect("run self-test");
    let st_stdout = String::from_utf8_lossy(&st_out.stdout);
    let st_stderr = String::from_utf8_lossy(&st_out.stderr);
    assert!(
        st_out.status.success(),
        "self-test failed (code={:?}):\nstdout:\n{st_stdout}\nstderr:\n{st_stderr}",
        st_out.status.code()
    );
    for i in 1..=7 {
        let needle = format!("[PASS] #{i:02} ");
        assert!(
            st_stdout.contains(&needle),
            "self-test output missing check `{needle}`:\n{st_stdout}"
        );
    }
    assert!(!st_stdout.contains("#08 "), "default mode has no host checks:\n{st_stdout}");

    // 2. Host self-test (--host): runs checks + CredMan roundtrip + profile cleanup verification
    let host_out = Command::new(&exe)
        .args(["self-test", "--host"])
        .output()
        .expect("run self-test --host");
    let host_stdout = String::from_utf8_lossy(&host_out.stdout);
    let host_stderr = String::from_utf8_lossy(&host_out.stderr);
    assert!(
        host_out.status.success(),
        "self-test --host failed (code={:?}):\nstdout:\n{host_stdout}\nstderr:\n{host_stderr}",
        host_out.status.code()
    );
    assert!(
        host_stdout.contains("[PASS] #08 ") && host_stdout.contains("[PASS] #09 "),
        "self-test --host missing #08/#09:\n{host_stdout}"
    );
    assert!(
        !dist_root.join("data").join("host-changes.log").exists(),
        "host-changes.log should be removed after self-test --host cleanup"
    );
}

#[test]
fn m006_package_guard_clean_and_negative_cases() {
    let root = project_root();
    let py = root.join(".venv").join("Scripts").join("python.exe");
    assert!(py.is_file(), "expected .venv python at `{}`", py.display());
    let pkg_script = root.join("scripts").join("package.py");
    assert!(pkg_script.is_file(), "expected scripts\\package.py");

    let work_dir = root.join(".tmp").join("m006_pkg_test");
    if work_dir.exists() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    fs::create_dir_all(&work_dir).expect("create work_dir");
    let _guard = WorkDirGuard(work_dir.clone());

    let clean_stage = work_dir.join("clean_stage");
    fs::create_dir_all(clean_stage.join("branding")).expect("create branding");
    for bin in ["code-sbx.exe"] {
        fs::copy(find_built_exe(bin), clean_stage.join(bin)).expect("copy bin");
    }
    fs::copy(root.join("assets").join("sandbox.toml"), clean_stage.join("sandbox.toml")).expect("copy sandbox.toml");
    fs::copy(root.join("assets").join("agent-rules.md"), clean_stage.join("agent-rules.md")).expect("copy agent-rules.md");
    fs::copy(root.join("assets").join("README.md"), clean_stage.join("README.md")).expect("copy README.md");
    fs::copy(root.join("assets").join("setup.bat"), clean_stage.join("setup.bat")).expect("copy setup.bat");
    fs::copy(root.join("assets").join("diagnose.bat"), clean_stage.join("diagnose.bat")).expect("copy diagnose.bat");
    fs::copy(root.join("branding").join("brand.toml"), clean_stage.join("branding").join("brand.toml")).expect("copy brand.toml");
    fs::copy(root.join("branding").join("icon.ico"), clean_stage.join("branding").join("icon.ico")).expect("copy icon.ico");
    fs::copy(root.join("branding").join("icon.svg"), clean_stage.join("branding").join("icon.svg")).expect("copy icon.svg");
    for doc in ["SECURITY.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"] {
        fs::copy(root.join(doc), clean_stage.join(doc)).expect("copy doc");
    }

    let clean_zip = work_dir.join("clean.zip");
    let ok_out = Command::new(&py)
        .args([
            pkg_script.to_string_lossy().as_ref(),
            "--stage-dir",
            clean_stage.to_string_lossy().as_ref(),
            "--out",
            clean_zip.to_string_lossy().as_ref(),
        ])
        .output()
        .expect("run package.py clean");
    assert!(
        ok_out.status.success(),
        "package.py failed on clean stage:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(clean_zip.is_file(), "clean zip should exist");
    let zip_list_out = Command::new(&py)
        .args([
            "-c",
            &format!(
                "import sys, zipfile; names = zipfile.ZipFile(r'{}').namelist(); assert names and all(n.startswith('code-sbx/') for n in names), names; assert 'code-sbx/code-sbx.exe' in names and 'code-sbx/branding/icon.ico' in names, names; assert [n for n in names if n.lower().endswith('.exe')] == ['code-sbx/code-sbx.exe'], names",
                clean_zip.display()
            ),
        ])
        .output()
        .expect("verify code-sbx/ zip root folder");
    assert!(
        zip_list_out.status.success(),
        "zip entries must all be nested under code-sbx/: {}",
        String::from_utf8_lossy(&zip_list_out.stderr)
    );

    // Negative test 1: seeded forbidden file (oauth_creds.json + app\dummy.txt)
    let bad_file_stage = work_dir.join("bad_file_stage");
    copy_dir_recursive(&clean_stage, &bad_file_stage);
    fs::write(bad_file_stage.join("oauth_creds.json"), "{}").expect("seed oauth_creds.json");
    fs::create_dir_all(bad_file_stage.join("app")).expect("seed app dir");
    fs::write(bad_file_stage.join("app").join("dummy.txt"), "x").expect("seed app dummy");

    let bad_file_out = Command::new(&py)
        .args([
            pkg_script.to_string_lossy().as_ref(),
            "--stage-dir",
            bad_file_stage.to_string_lossy().as_ref(),
            "--out",
            work_dir.join("bad1.zip").to_string_lossy().as_ref(),
            "--skip-cli-help",
        ])
        .output()
        .expect("run package.py bad file");
    assert!(
        !bad_file_out.status.success(),
        "package.py must fail when forbidden files/dirs are present"
    );

    // Negative test 1b: no executable other than code-sbx.exe (the removed desktop shims) must not be in the release
    let bad_exe_stage = work_dir.join("bad_exe_stage");
    copy_dir_recursive(&clean_stage, &bad_exe_stage);
    fs::copy(clean_stage.join("code-sbx.exe"), bad_exe_stage.join("legacy-shim.exe")).expect("seed shim exe");
    let bad_exe_out = Command::new(&py)
        .args([
            pkg_script.to_string_lossy().as_ref(),
            "--stage-dir",
            bad_exe_stage.to_string_lossy().as_ref(),
            "--out",
            work_dir.join("bad1b.zip").to_string_lossy().as_ref(),
            "--skip-cli-help",
        ])
        .output()
        .expect("run package.py bad exe");
    assert!(
        !bad_exe_out.status.success(),
        "package.py must fail when an executable other than code-sbx.exe is present"
    );
    assert!(
        String::from_utf8_lossy(&bad_exe_out.stderr).contains("legacy-shim.exe"),
        "the error must name the extra executable"
    );

    // Negative test 2: seeded forbidden absolute claim ("100% secure")
    let bad_claim_stage = work_dir.join("bad_claim_stage");
    copy_dir_recursive(&clean_stage, &bad_claim_stage);
    fs::write(
        bad_claim_stage.join("README.md"),
        "# code-sbx\nThis sandbox is 100% secure.\n",
    )
    .expect("seed bad claim");

    let bad_claim_out = Command::new(&py)
        .args([
            pkg_script.to_string_lossy().as_ref(),
            "--stage-dir",
            bad_claim_stage.to_string_lossy().as_ref(),
            "--out",
            work_dir.join("bad2.zip").to_string_lossy().as_ref(),
            "--skip-cli-help",
        ])
        .output()
        .expect("run package.py bad claim");
    assert!(
        !bad_claim_out.status.success(),
        "package.py must fail when forbidden absolute claims are present"
    );

    // Negative tests for the allow-list, licence, notice, Apache-text and widened-claims rules.
    let run_stage = |name: &str, mutate: &dyn Fn(&Path)| -> std::process::Output {
        let stage = work_dir.join(name);
        copy_dir_recursive(&clean_stage, &stage);
        mutate(&stage);
        Command::new(&py)
            .args([
                pkg_script.to_string_lossy().as_ref(),
                "--stage-dir",
                stage.to_string_lossy().as_ref(),
                "--out",
                work_dir.join(format!("{name}.zip")).to_string_lossy().as_ref(),
                "--skip-cli-help",
            ])
            .output()
            .expect("run package.py negative case")
    };
    let expect_fail = |name: &str, needle: &str, mutate: &dyn Fn(&Path)| {
        let out = run_stage(name, mutate);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "case `{name}` must fail");
        assert!(stderr.contains(needle), "case `{name}` must report `{needle}`:\n{stderr}");
    };

    // allow-list: a harmless unknown file passes the deny list but is not on the allow-list
    expect_fail("bad_unknown_stage", "allow-list", &|s| {
        fs::write(s.join("extra-notes.txt"), "hello\n").expect("seed extra file");
    });
    // LICENSE rules
    expect_fail("bad_lic_apache_stage", "Apache full text", &|s| {
        fs::write(
            s.join("LICENSE"),
            "Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n",
        )
        .expect("seed apache LICENSE");
    });
    expect_fail("bad_lic_placeholder_stage", "placeholder", &|s| {
        let p = s.join("LICENSE");
        let t = fs::read_to_string(&p).expect("read LICENSE");
        fs::write(&p, t.replace("Ihsan", "${licensor name}")).expect("seed placeholder");
    });
    expect_fail("bad_lic_edit_stage", "SHA-256", &|s| {
        let p = s.join("LICENSE");
        let mut t = fs::read_to_string(&p).expect("read LICENSE");
        t.push_str("\nExtra permissive line.\n");
        fs::write(&p, t).expect("seed edited LICENSE");
    });
    // NOTICE rule
    expect_fail("bad_notice_stage", "NOTICE must contain", &|s| {
        fs::write(s.join("NOTICE"), "code-sbx\nCopyright 2026 Ihsan\n").expect("seed NOTICE");
    });
    // Apache text in a packaged doc
    expect_fail("bad_apache_doc_stage", "Apache License, Version 2.0", &|s| {
        let p = s.join("SECURITY.md");
        let mut t = fs::read_to_string(&p).expect("read SECURITY.md");
        t.push_str("\nLicensed under the Apache License, Version 2.0.\n");
        fs::write(&p, t).expect("seed apache SECURITY.md");
    });
    // each widened claim phrase
    for (i, phrase) in ["100 %", "cannot escape", "fully secure", "impossible", "guaranteed"]
        .iter()
        .enumerate()
    {
        expect_fail(&format!("bad_phrase_stage_{i}"), "absolute claim", &|s| {
            fs::write(s.join("README.md"), format!("# code-sbx\nThe sandbox is {phrase}.\n"))
                .expect("seed claim phrase");
        });
    }
}
