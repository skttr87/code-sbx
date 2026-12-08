use std::fs;
use std::path::PathBuf;
use std::process::Command;

use code_sbx::acl::{check_persistent_acls, stamp_dist_acls};
use code_sbx::host::{ConsentMode, cleanup_host, ensure_host_consent_and_register, host_changes_log_path};
fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct TestCleanupGuard {
    dist_root: PathBuf,
    mock_host: PathBuf,
}

impl Drop for TestCleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_host(&self.dist_root);
        let _ = fs::remove_dir_all(&self.dist_root);
        let _ = fs::remove_dir_all(&self.mock_host);
    }
}

#[test]
fn volume_supports_persistent_acls() {
    check_persistent_acls(&project_root()).expect("workspace volume must support FILE_PERSISTENT_ACLS");
}

#[test]
fn m002_acceptance_criteria_end_to_end() {
    let tmp = project_root().join(".tmp");
    let dist_root = tmp.join("test-dist-m002");
    let mock_host = tmp.join("mock-host-m002");
    let _ = fs::remove_dir_all(&dist_root);
    let _ = fs::remove_dir_all(&mock_host);

    let _guard = TestCleanupGuard {
        dist_root: dist_root.clone(),
        mock_host: mock_host.clone(),
    };

    fs::create_dir_all(&dist_root).expect("create test-dist");
    fs::create_dir_all(&mock_host).expect("create mock-host");
    fs::write(mock_host.join("host_secret.txt"), "HOST_SECRET_DATA").expect("write mock-host file");

    // 1. First-run consent (non-interactive test flag) + HKCU profile registration + host-changes.log
    let ac_sid = ensure_host_consent_and_register(&dist_root, ConsentMode::AcceptHostChanges)
        .expect("register CodeSbx.Cmd");
    let log_path = host_changes_log_path(&dist_root);
    assert!(log_path.exists(), "host-changes.log must exist after registration");
    let log_text = fs::read_to_string(&log_path).expect("read host-changes.log");
    assert!(
        log_text.contains("APPCONTAINER_PROFILE|CodeSbx.Cmd|"),
        "host-changes.log must record CodeSbx.Cmd"
    );

    // 2. Stamp Tier-2-Only ACLs & Integrity Labels
    stamp_dist_acls(&dist_root, &ac_sid).expect("stamp_dist_acls");
    fs::write(dist_root.join("data").join("private.txt"), "PRIVATE_DATA")
        .expect("write dist/data/private.txt");
    fs::write(dist_root.join("tools").join("tool.txt"), "TOOL_READONLY")
        .expect("write dist/tools/tool.txt");

    // Verify idempotency: second call succeeds without errors
    stamp_dist_acls(&dist_root, &ac_sid).expect("idempotent stamp_dist_acls");

    // Sandbox properties (file grants, host isolation, job kill) are checked on the new session
    // path in tests\m008_session_properties.rs. The old desktop spawn path no longer exists.
    let ws_dir = dist_root.join("workspace");

    // 4. AC2: Junction in dist\workspace pointing outside it is refused by ACL stamper
    let junction_path = ws_dir.join("escape_junction");
    let mklink_status = Command::new("cmd.exe")
        .args([
            "/c",
            "mklink",
            "/J",
            &junction_path.to_string_lossy(),
            &mock_host.to_string_lossy(),
        ])
        .status()
        .expect("run mklink /J");
    assert!(mklink_status.success(), "mklink /J should create test junction");
    let junc_res = stamp_dist_acls(&dist_root, &ac_sid);
    assert!(
        junc_res.is_err(),
        "stamp_dist_acls must refuse junction escaping dist_root"
    );
    // Remove junction so cleanup succeeds cleanly
    let _ = fs::remove_dir(&junction_path);

    // 6. AC5: cleanup-host removes CodeSbx.Cmd and host-changes.log
    let actions = cleanup_host(&dist_root).expect("cleanup_host");
    assert!(
        !actions.is_empty(),
        "cleanup_host should report removed artifacts"
    );
    assert!(
        !log_path.exists(),
        "host-changes.log must be removed by cleanup-host"
    );
}
