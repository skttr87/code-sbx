//! M003 seam that outlived the desktop path: `heal_project_inheritance` clears a protected DACL on a
//! project folder fast and idempotently, and the reparse check accepts it. (The legacy shim, ConPTY
//! session and control-pipe parts were removed with the desktop VSCodium launcher in M009 Step 5.)

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use code_sbx::acl::{heal_project_inheritance, stamp_dist_acls, validate_no_escaping_reparse_points};
use code_sbx::host::{ConsentMode, cleanup_host, ensure_host_consent_and_register};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct M003CleanupGuard {
    dist_root: PathBuf,
}

impl Drop for M003CleanupGuard {
    fn drop(&mut self) {
        let _ = cleanup_host(&self.dist_root);
        let _ = fs::remove_dir_all(&self.dist_root);
    }
}

#[test]
fn m003_heal_project_inheritance_clears_a_protected_dacl_fast_and_idempotently() {
    let dist_root = project_root().join(".tmp").join("m003_dist");
    let _ = fs::remove_dir_all(&dist_root);
    let _guard = M003CleanupGuard { dist_root: dist_root.clone() };

    let ac_sid = ensure_host_consent_and_register(&dist_root, ConsentMode::AcceptHostChanges)
        .expect("register CodeSbx.Cmd");
    let ws_dir = dist_root.join("workspace");
    let proj_dir = ws_dir.join("demo-proj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::create_dir_all(dist_root.join("tools")).unwrap();
    fs::create_dir_all(dist_root.join("data")).unwrap();
    fs::create_dir_all(dist_root.join("sandbox-data")).unwrap();
    stamp_dist_acls(&dist_root, &ac_sid).expect("stamp_dist_acls");

    // make the project DACL protected (breaks inheritance)
    let proj_w: Vec<u16> = proj_dir.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(
            proj_w.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    assert!(!h.is_null());
    unsafe {
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc_get = GetSecurityInfo(
            h,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut sd,
        );
        assert_eq!(rc_get, 0, "GetSecurityInfo failed");
        let rc_set = SetSecurityInfo(
            h,
            1,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        assert_eq!(rc_set, 0, "SetSecurityInfo(PROTECTED_DACL) failed");
        if !sd.is_null() {
            windows_sys::Win32::Foundation::LocalFree(sd);
        }
        windows_sys::Win32::Foundation::CloseHandle(h);
    }

    let t0 = Instant::now();
    let healed = heal_project_inheritance(&proj_dir, &ws_dir).expect("heal");
    let elapsed = t0.elapsed();
    assert!(healed, "SE_DACL_PROTECTED should be cleared");
    assert!(elapsed.as_millis() < 20, "heal_project_inheritance should be fast, took {elapsed:?}");
    assert!(
        !heal_project_inheritance(&proj_dir, &ws_dir).expect("idempotent"),
        "second call should be a no-op"
    );
    validate_no_escaping_reparse_points(&proj_dir, &ws_dir).expect("reparse check");
}
