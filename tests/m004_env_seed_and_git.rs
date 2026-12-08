use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use code_sbx::config::SandboxConfig;
use code_sbx::seed::seed_all;
use code_sbx::shim::sync_git_info_exclude;

fn temp_dist(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".tmp")
        .join(format!("m004-{name}-{nanos}"));
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_bin() -> &'static Path {
    Path::new(r"D:\dev\git\cmd\git.exe")
}

#[test]
fn m004_git_hooks_disabled_and_ai_files_hidden_without_touching_gitignore() {
    let dist = temp_dist("git-hardening");
    let mut cfg = SandboxConfig::default();
    cfg.identity.git_name = "Ihsan".to_string();
    cfg.identity.git_email = "ihsan@code-sbx.local".to_string();
    seed_all(&dist, &cfg).expect("seed_all");

    let proj = dist.join("workspace").join("demo-app");
    fs::create_dir_all(proj.join("src").join("plan")).unwrap();
    fs::write(proj.join("src").join("plan").join("billing.rs"), "pub fn plan() {}\n").unwrap();
    fs::write(proj.join(".gitignore"), "target/\n").unwrap();

    let tier1_home = dist.join("data").join("home");
    let git_global_cfg = tier1_home.join(".gitconfig");

    let run_git = |args: &[&str]| {
        Command::new(git_bin())
            .args(args)
            .current_dir(&proj)
            .env("HOME", &tier1_home)
            .env("USERPROFILE", &tier1_home)
            .env("GIT_CONFIG_GLOBAL", &git_global_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("invoke git")
    };

    assert!(run_git(&["init", "-q"]).status.success(), "git init");
    sync_git_info_exclude(&proj).expect("sync_git_info_exclude");

    // Seed a malicious/booby-trapped .git/hooks/pre-commit that creates a marker and exits 1
    let hook_marker = proj.join("hook_ran_marker.txt");
    let hooks_dir = proj.join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::write(
        hooks_dir.join("pre-commit"),
        format!("#!/bin/sh\necho pwned > \"{}\"\nexit 1\n", hook_marker.display()),
    )
    .unwrap();
    fs::write(
        hooks_dir.join("pre-commit.bat"),
        format!("@echo off\r\necho pwned > \"{}\"\r\nexit /b 1\r\n", hook_marker.display()),
    )
    .unwrap();

    // Create AI agent files inside the workspace repo
    fs::write(proj.join("CLAUDE.md"), "# local ai instructions\n").unwrap();
    fs::write(proj.join("AGENTS.md"), "# local agent rules\n").unwrap();
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();

    // AC6: git status --porcelain must NOT show CLAUDE.md, AGENTS.md, or .claude/,
    //      MUST show user's legitimate src/plan/billing.rs, and .gitignore is untouched!
    let status_out = run_git(&["status", "--porcelain"]);
    assert!(status_out.status.success());
    let status_txt = String::from_utf8_lossy(&status_out.stdout);
    assert!(!status_txt.contains("CLAUDE.md"), "CLAUDE.md leaked into git status: {status_txt}");
    assert!(!status_txt.contains("AGENTS.md"), "AGENTS.md leaked into git status: {status_txt}");
    assert!(!status_txt.contains(".claude"), ".claude leaked into git status: {status_txt}");
    assert!(
        status_txt.contains("src/plan/billing.rs") || status_txt.contains("src/"),
        "legitimate src/plan/ folder must NOT be hidden: {status_txt}"
    );
    assert_eq!(fs::read_to_string(proj.join(".gitignore")).unwrap(), "target/\n");

    // AC4: git add . && git commit must succeed and NOT execute .git/hooks/pre-commit!
    assert!(run_git(&["add", "."]).status.success());
    let commit_out = run_git(&["commit", "-m", "Initial clean commit"]);
    assert!(
        commit_out.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    assert!(
        !hook_marker.exists(),
        ".git/hooks/pre-commit MUST NOT execute when core.hooksPath points to git-hooks-empty"
    );

    // Post-commit git status must be 100% empty even with CLAUDE.md & .claude/ present on disk
    let status_after = run_git(&["status", "--porcelain"]);
    assert!(
        String::from_utf8_lossy(&status_after.stdout).trim().is_empty(),
        "git status after commit should be clean"
    );

    // AC5: code-sbx.exe check-boundary CLI binary test (0 bytes stdout on in-project path, exit 2 on escape)
    let code_sbx_exe = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join("code-sbx.exe");
    if code_sbx_exe.is_file() {
        use std::process::Stdio;
        use std::io::Write;

        let mut ok_child = Command::new(&code_sbx_exe)
            .arg("check-boundary")
            .arg(&dist)
            .current_dir(&proj)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let ok_json = format!(
            r#"{{"cwd":"{}","tool_name":"Read","tool_input":{{"file_path":"src/plan/billing.rs"}}}}"#,
            proj.to_string_lossy().replace('\\', "\\\\")
        );
        ok_child.stdin.as_mut().unwrap().write_all(ok_json.as_bytes()).unwrap();
        let ok_res = ok_child.wait_with_output().unwrap();
        assert_eq!(ok_res.status.code(), Some(0));
        assert!(ok_res.stdout.is_empty(), "check-boundary must emit 0 stdout bytes when allowed");

        let mut bad_child = Command::new(&code_sbx_exe)
            .arg("check-boundary")
            .arg(&dist)
            .current_dir(&proj)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let bad_json = format!(
            r#"{{"cwd":"{}","tool_name":"Read","tool_input":{{"file_path":"../other-proj/secret.env"}}}}"#,
            proj.to_string_lossy().replace('\\', "\\\\")
        );
        bad_child.stdin.as_mut().unwrap().write_all(bad_json.as_bytes()).unwrap();
        let bad_res = bad_child.wait_with_output().unwrap();
        assert_eq!(bad_res.status.code(), Some(2));
    }

    let _ = fs::remove_dir_all(&dist);
}
