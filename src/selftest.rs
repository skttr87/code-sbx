use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_SESSION, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredReadW, CredWriteW,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, EqualSid, GetAce, GetAclInformation,
    GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SYSTEM_MANDATORY_LABEL_ACE, WinLowLabelSid, WinMediumLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, OPEN_EXISTING};

use crate::acl::{
    DirPolicy, apply_dir_policy, current_user_sid, validate_no_escaping_reparse_points,
};
use crate::appcontainer::{APPCONTAINER_NAME, OwnedSid, derive_appcontainer_sid};
use crate::config::SandboxConfig;
use crate::host::{ConsentMode, cleanup_host, ensure_host_consent_and_register};
use crate::{OwnedHandle, format_win32_error, last_win32_error, to_wide};

const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
const RT_VERSION: usize = 16;
const RT_MANIFEST: usize = 24;
const SE_FILE_OBJECT: i32 = 1;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: HANDLE, dwFlags: u32) -> *mut c_void;
    fn FreeLibrary(hLibModule: *mut c_void) -> i32;
    fn FindResourceW(
        hModule: *mut c_void,
        lpName: *const u16,
        lpType: *const u16,
    ) -> *mut c_void;
    fn LoadResource(hModule: *mut c_void, hResInfo: *mut c_void) -> *mut c_void;
    fn LockResource(hResData: *mut c_void) -> *const c_void;
    fn SizeofResource(hModule: *mut c_void, hResInfo: *mut c_void) -> u32;
}

struct LoadedDatafile(*mut c_void);

impl Drop for LoadedDatafile {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TempJunctionGuard(PathBuf);

impl Drop for TempJunctionGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

struct HostCleanupGuard<'a> {
    dist_root: &'a Path,
    active: bool,
}

impl Drop for HostCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = cleanup_host(self.dist_root);
        }
    }
}

struct SelftestCredGuard(Vec<u16>);

impl Drop for SelftestCredGuard {
    fn drop(&mut self) {
        unsafe {
            CredDeleteW(self.0.as_ptr(), CRED_TYPE_GENERIC, 0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckOutcome {
    Pass,
    Fail,
    Skip,
}

struct CheckRecord {
    id: usize,
    name: &'static str,
    outcome: CheckOutcome,
    detail: String,
}

fn find_exe_candidate(dist_root: &Path, name: &str) -> Option<PathBuf> {
    let p1 = dist_root.join(name);
    if p1.is_file() {
        return Some(p1);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p2 = dir.join(name);
            if p2.is_file() {
                return Some(p2);
            }
        }
    }
    None
}

fn read_pe_resource(exe_path: &Path, res_type: usize, res_id: usize) -> Result<Vec<u8>, String> {
    let path_w = to_wide(&exe_path.to_string_lossy());
    let hmod = unsafe { LoadLibraryExW(path_w.as_ptr(), null_mut(), LOAD_LIBRARY_AS_DATAFILE) };
    if hmod.is_null() {
        return Err(format!(
            "LoadLibraryExW(`{}`) failed: {}",
            exe_path.display(),
            last_win32_error()
        ));
    }
    let _guard = LoadedDatafile(hmod);

    let hres = unsafe { FindResourceW(hmod, res_id as *const u16, res_type as *const u16) };
    if hres.is_null() {
        return Err(format!(
            "FindResourceW(type={res_type}, id={res_id}) failed on `{}`: {}",
            exe_path.display(),
            last_win32_error()
        ));
    }
    let size = unsafe { SizeofResource(hmod, hres) } as usize;
    let hdata = unsafe { LoadResource(hmod, hres) };
    if hdata.is_null() || size == 0 {
        return Err(format!("LoadResource failed on `{}`", exe_path.display()));
    }
    let ptr = unsafe { LockResource(hdata) };
    if ptr.is_null() {
        return Err(format!("LockResource failed on `{}`", exe_path.display()));
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), size) };
    Ok(slice.to_vec())
}

fn utf16le_bytes_to_lossy(bytes: &[u8]) -> String {
    let u16s: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&u16s)
}

fn check_1_pe_branding(dist_root: &Path) -> Result<String, String> {
    let bins = [("code-sbx.exe", "code-sbx.exe")];
    for (bin_name, expected_orig) in bins {
        let exe = find_exe_candidate(dist_root, bin_name)
            .ok_or_else(|| format!("missing `{bin_name}` in `{}`", dist_root.display()))?;
        let manifest = read_pe_resource(&exe, RT_MANIFEST, 1)?;
        let manifest_str = String::from_utf8_lossy(&manifest);
        if !manifest_str.contains("longPathAware")
            || !manifest_str.contains(">true</longPathAware>")
        {
            return Err(format!(
                "`{}` manifest missing <longPathAware>true</longPathAware>",
                exe.display()
            ));
        }

        let ver = read_pe_resource(&exe, RT_VERSION, 1)?;
        let ver_str = utf16le_bytes_to_lossy(&ver);
        for needle in ["Ihsan", "Copyright", "2026", expected_orig] {
            if !ver_str.contains(needle) {
                return Err(format!(
                    "`{}` VERSIONINFO missing `{needle}`",
                    exe.display()
                ));
            }
        }
    }
    Ok("code-sbx.exe verified (Ihsan, Copyright 2026, OriginalFilename, longPathAware)".to_string())
}

/// A fresh folder below the host-only `data\` with a unique name (process ID and random part). It must not exist
/// yet: `create_dir` fails when it does, and the check then refuses to run in it. Nothing the sandbox can write
/// (`workspace\`, `data\sandbox-home`) is used for test folders.
fn create_scratch_dir(dist_root: &Path) -> Result<PathBuf, String> {
    let data = dist_root.join("data");
    fs::create_dir_all(&data).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", data.display()))?;
    let name = format!("selftest-{}-{}", std::process::id(), crate::ide_server::random_hex(6)?);
    let dir = data.join(name);
    fs::create_dir(&dir).map_err(|e| format!("refusing to run: cannot create a fresh test folder `{}` ({e})", dir.display()))?;
    Ok(dir)
}

/// Start of the detail of a check that was not run (shown as SKIP, not counted as a failure).
const SKIP_PREFIX: &str = "SKIPPED:";

/// The first character of `p` that `cmd.exe` treats as an operator or expansion (`& ^ | < > % "`).
fn cmd_metachar_in(p: &Path) -> Option<char> {
    p.to_string_lossy().chars().find(|c| "&^|<>%\"".contains(*c))
}

fn check_2_junction_rejected(dist_root: &Path, scratch: &Path, ac_sid: &OwnedSid) -> Result<String, String> {
    let user_sid = current_user_sid()?;
    let outside_target = Path::new(r"C:\Windows\System32");
    let junc = scratch.join("escape-junc");
    let _junc_guard = TempJunctionGuard(junc.clone());
    if junc.exists() {
        let _ = fs::remove_dir(&junc);
    }

    // the junction is made through `cmd /c mklink`: a path with cmd metacharacters would be interpreted by
    // cmd, so the check is skipped (and says so) instead of running a path through the shell
    if let Some(c) = cmd_metachar_in(&junc) {
        return Ok(format!("{SKIP_PREFIX} the install path contains `{c}`, which cmd would interpret; junction check not run"));
    }
    let status = std::process::Command::new(crate::system32_dir().join("cmd.exe"))
        .args([
            "/c",
            "mklink",
            "/J",
            &junc.to_string_lossy(),
            &outside_target.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("mklink /J failed: {e}"))?;
    if !status.status.success() {
        return Err("failed to create test junction via mklink /J".to_string());
    }

    if validate_no_escaping_reparse_points(&junc, scratch).is_ok() {
        return Err("validate_no_escaping_reparse_points accepted escaping junction".to_string());
    }
    if apply_dir_policy(&junc, dist_root, DirPolicy::Workspace, &user_sid, ac_sid).is_ok() {
        return Err("apply_dir_policy accepted escaping junction".to_string());
    }

    Ok("Escaping junction rejected by the link check and the ACL stamper".to_string())
}

fn check_dir_integrity_level(path: &Path, expected_low: bool) -> Result<(), String> {
    let wide = to_wide(&path.to_string_lossy());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x0002_0000, // READ_CONTROL
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            0x0220_0000, // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW(`{}`) failed: {}", path.display(), last_win32_error()))?;

    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let mut sacl: *mut ACL = null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut sacl,
            &raw mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "GetSecurityInfo(LABEL, `{}`) failed: {}",
            path.display(),
            format_win32_error(rc)
        ));
    }
    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let mut present = 0i32;
    let mut defaulted = 0i32;
    let mut actual_sacl: *mut ACL = null_mut();
    if unsafe { GetSecurityDescriptorSacl(sd, &raw mut present, &raw mut actual_sacl, &raw mut defaulted) } == 0
        || present == 0
        || actual_sacl.is_null()
    {
        return Err(format!("`{}` has no SACL label", path.display()));
    }

    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        GetAclInformation(
            actual_sacl,
            (&raw mut info).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(format!("GetAclInformation failed: {}", last_win32_error()));
    }

    let target_sid = if expected_low {
        OwnedSid::well_known(WinLowLabelSid)?
    } else {
        OwnedSid::well_known(WinMediumLabelSid)?
    };

    for i in 0..info.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        if unsafe { GetAce(actual_sacl, i, &raw mut ace_ptr) } != 0 && !ace_ptr.is_null() {
            let ace = unsafe { &*(ace_ptr.cast::<SYSTEM_MANDATORY_LABEL_ACE>()) };
            if ace.Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE {
                let sid_ptr = (&raw const ace.SidStart).cast::<c_void>() as *mut c_void;
                if unsafe { EqualSid(sid_ptr, target_sid.as_psid()) } != 0 {
                    return Ok(());
                }
            }
        }
    }

    let expected_name = if expected_low { "Low" } else { "Medium" };
    Err(format!(
        "`{}` missing {expected_name} Mandatory Integrity Label",
        path.display()
    ))
}

fn check_3_integrity_labels(dist_root: &Path) -> Result<String, String> {
    check_dir_integrity_level(&dist_root.join("workspace"), true)?;
    check_dir_integrity_level(&dist_root.join("data"), false)?;
    Ok("Low IL on workspace; Medium IL on data".to_string())
}

fn credman_roundtrip_check() -> Result<String, String> {
    let target_name = "code-sbx-selftest-cred";
    let target_w = to_wide(target_name);
    let _cred_guard = SelftestCredGuard(target_w.clone());

    let mut secret = b"selftest-secret-payload".to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_ptr() as *mut u16,
        Comment: null_mut(),
        LastWritten: windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: secret.len() as u32,
        CredentialBlob: secret.as_mut_ptr(),
        Persist: CRED_PERSIST_SESSION,
        AttributeCount: 0,
        Attributes: null_mut(),
        TargetAlias: null_mut(),
        UserName: null_mut(),
    };
    if unsafe { CredWriteW(&raw const cred, 0) } == 0 {
        return Err(format!("CredWriteW failed: {}", last_win32_error()));
    }

    let mut read_ptr: *mut CREDENTIALW = null_mut();
    if unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &raw mut read_ptr) } == 0
        || read_ptr.is_null()
    {
        return Err(format!("CredReadW failed: {}", last_win32_error()));
    }
    let read_ok = unsafe {
        let c = &*read_ptr;
        let blob = std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize);
        blob == secret.as_slice()
    };
    unsafe {
        windows_sys::Win32::Security::Credentials::CredFree(read_ptr.cast());
    }
    if !read_ok {
        return Err("CredReadW payload mismatch".to_string());
    }
    if unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        return Err(format!("CredDeleteW failed: {}", last_win32_error()));
    }
    Ok("Reversible `code-sbx-selftest-cred` CredMan round-trip + delete OK (Tier-1 DPAPI skipped per S1/S2 NO-GO)".to_string())
}

/// Host-free: the job UI limits are exactly 0xFF (clipboard read and write, atoms, handles, desktop, ...).
fn check_ui_limits_constant() -> Result<String, String> {
    let v = crate::job::SANDBOX_UI_LIMITS;
    if v != 0xFF {
        return Err(format!("SANDBOX_UI_LIMITS is 0x{v:X}, expected 0xFF"));
    }
    Ok("job UI limits constant is 0xFF".to_string())
}

/// Host-free: the raw hard-error mode written for every sandbox process is 0x8002.
fn check_error_mode_constant() -> Result<String, String> {
    let v = crate::job::HARD_ERROR_MODE_RAW;
    if v != 0x8002 {
        return Err(format!("HARD_ERROR_MODE_RAW is 0x{v:X}, expected 0x8002"));
    }
    Ok("raw hard-error mode constant is 0x8002 (reads back as 0x8003)".to_string())
}

/// Host-free: with a host environment full of `C:\Users\...` values, the product environment
/// block keeps none of them (the dist path used here is not under C:\Users).
fn check_env_has_no_users_path() -> Result<String, String> {
    let fake: std::collections::HashMap<&str, &str> = [
        ("SystemRoot", r"C:\WINDOWS"),
        ("USERPROFILE", r"C:\Users\Someone"),
        ("HOME", r"C:\Users\Someone"),
        ("APPDATA", r"C:\Users\Someone\AppData\Roaming"),
        ("LOCALAPPDATA", r"C:\Users\Someone\AppData\Local"),
        ("TEMP", r"C:\Users\Someone\AppData\Local\Temp"),
        ("TMP", r"C:\Users\Someone\AppData\Local\Temp"),
        ("PATH", r"C:\Users\Someone\bin"),
        ("PSModulePath", r"C:\Users\Someone\Documents\WindowsPowerShell\Modules"),
        ("OneDrive", r"C:\Users\Someone\OneDrive"),
    ]
    .into_iter()
    .collect();
    let host = |k: &str| fake.get(k).map(|v| (*v).to_string());
    let dist = Path::new(r"D:\code-sbx-selftest\dist");
    let map = crate::env_block::build_sandbox_env_map(dist, &SandboxConfig::default(), &host);
    if map.is_empty() {
        return Err("environment builder returned no variables".to_string());
    }
    for (k, (_, v)) in &map {
        if v.to_ascii_lowercase().contains(r"c:\users") {
            return Err(format!("{k} carries a C:\\Users path: {v}"));
        }
    }
    Ok(format!("{} variables, none under C:\\Users", map.len()))
}

/// Host-free: the letter choice order (last used, preferred, Z: downwards; never A:, B:, C:).
fn check_letter_choice_order() -> Result<String, String> {
    use crate::drive::choose_letter;
    use std::collections::BTreeSet;
    let set = |s: &str| -> BTreeSet<char> { s.chars().collect() };
    type Case = (Option<char>, Option<char>, BTreeSet<char>, Result<char, ()>);
    let cases: [Case; 6] = [
        (Some('M'), Some('X'), set(""), Ok('M')),
        (Some('M'), Some('X'), set("M"), Ok('X')),
        (None, Some('X'), set(""), Ok('X')),
        (Some('M'), Some('X'), set("MX"), Ok('Z')),
        (None, None, set("ZYX"), Ok('W')),
        (Some('A'), Some('C'), set("DEFGHIJKLMNOPQRSTUVWXYZ"), Err(())),
    ];
    for (i, (last, pref, used, want)) in cases.iter().enumerate() {
        let got = choose_letter(*last, *pref, used).map_err(|_| ());
        if got != *want {
            return Err(format!("case {i}: got {got:?}, expected {want:?}"));
        }
    }
    Ok("last used, then preferred, then Z: downwards; A:/B:/C: never chosen".to_string())
}

/// The host-free items that change and create nothing (for `code-sbx report`), one line each.
pub fn host_free_summary() -> Vec<String> {
    let items: [(&str, Result<String, String>); 4] = [
        ("Job UI limits constant (0xFF)", check_ui_limits_constant()),
        ("Raw hard-error mode constant (0x8002)", check_error_mode_constant()),
        ("Sandbox environment has no C:\\Users path", check_env_has_no_users_path()),
        ("Drive letter choice order", check_letter_choice_order()),
    ];
    items
        .into_iter()
        .map(|(n, r)| match r {
            Ok(d) => format!("[PASS] {n}: {d}"),
            Err(d) => format!("[FAIL] {n}: {d}"),
        })
        .collect()
}

/// Run `code-sbx.exe self-test [--host]`. Default mode changes nothing outside the code-sbx folder: it never starts a
/// program from, and never writes into, `workspace\`, `data\sandbox-home` or a project `.venv`; its one test folder
/// lives in the host-only `data\` and is removed again. The launch
/// self-test and the isolation report live in `self-test --isolation` (see `isolation.rs`).
pub fn run_selftest(dist_root: &Path, host_mode: bool) -> i32 {
    println!(
        "code-sbx self-test ({} mode) in `{}`",
        if host_mode { "host" } else { "default (nothing outside this folder changes)" },
        dist_root.display()
    );

    let mut host_guard = HostCleanupGuard {
        dist_root,
        active: host_mode,
    };

    let ac_sid = if host_mode {
        match ensure_host_consent_and_register(dist_root, ConsentMode::AcceptHostChanges) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[FAIL] host registration failed: {e}");
                return 1;
            }
        }
    } else {
        match derive_appcontainer_sid() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[FAIL] derive_appcontainer_sid failed: {e}");
                return 1;
            }
        }
    };

    let scratch = create_scratch_dir(dist_root);
    let _scratch_guard = scratch.as_ref().ok().cloned().map(TempDirGuard);

    let mut records: Vec<CheckRecord> = Vec::new();
    fn push_res(
        records: &mut Vec<CheckRecord>,
        id: usize,
        name: &'static str,
        res: Result<String, String>,
    ) {
        match res {
            Ok(detail) => records.push(CheckRecord {
                id,
                name,
                outcome: if detail.starts_with(SKIP_PREFIX) { CheckOutcome::Skip } else { CheckOutcome::Pass },
                detail,
            }),
            Err(detail) => records.push(CheckRecord {
                id,
                name,
                outcome: CheckOutcome::Fail,
                detail,
            }),
        }
    }

    push_res(&mut records, 1, "PE branding & <longPathAware>", check_1_pe_branding(dist_root));
    let junction = scratch.clone().and_then(|dir| check_2_junction_rejected(dist_root, &dir, &ac_sid));
    push_res(&mut records, 2, "Escaping junction rejection", junction);
    push_res(&mut records, 3, "Mandatory Integrity Labels (Low/Medium)", check_3_integrity_labels(dist_root));
    push_res(&mut records, 4, "Job UI limits constant (0xFF)", check_ui_limits_constant());
    push_res(&mut records, 5, "Raw hard-error mode constant (0x8002)", check_error_mode_constant());
    push_res(&mut records, 6, "Sandbox environment has no C:\\Users path", check_env_has_no_users_path());
    push_res(&mut records, 7, "Drive letter choice order", check_letter_choice_order());

    if host_mode {
        push_res(&mut records, 8, "Host CredMan reversible round-trip", credman_roundtrip_check());
        let cleanup_res = cleanup_host(dist_root).and_then(|actions| {
            host_guard.active = false;
            // Verify zero lingering selftest cred
            let target_w = to_wide("code-sbx-selftest-cred");
            let mut read_ptr: *mut CREDENTIALW = null_mut();
            let exists = unsafe {
                CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &raw mut read_ptr)
            };
            if exists != 0 && !read_ptr.is_null() {
                unsafe {
                    windows_sys::Win32::Security::Credentials::CredFree(read_ptr.cast());
                }
                return Err("code-sbx-selftest-cred still present after cleanup".to_string());
            }
            // Verify the CodeSbx.Cmd profile is gone after DeleteAppContainerProfile
            if crate::cleanup::appcontainer_profile_exists() {
                return Err(format!("{APPCONTAINER_NAME} profile still registered after cleanup-host"));
            }
            Ok(format!("cleanup-host verified ({} actions)", actions.len()))
        });
        push_res(&mut records, 9, "Host cleanup verification", cleanup_res);
    }

    let mut failed = 0usize;
    for r in &records {
        let tag = match r.outcome {
            CheckOutcome::Pass => "PASS",
            CheckOutcome::Skip => "SKIP",
            CheckOutcome::Fail => {
                failed += 1;
                "FAIL"
            }
        };
        println!("[{tag}] #{:02} {}: {}", r.id, r.name, r.detail);
    }

    println!(
        "self-test summary: {} total, {} failed",
        records.len(),
        failed
    );
    if failed == 0 { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_metacharacters_in_a_path_are_found() {
        assert_eq!(cmd_metachar_in(Path::new(r"D:\a b\c")), None);
        for (p, c) in [(r"D:\a&b", '&'), (r"D:\a^b", '^'), (r"D:\a|b", '|'), (r"D:\a%b", '%'), (r"D:\a<b", '<')] {
            assert_eq!(cmd_metachar_in(Path::new(p)), Some(c));
        }
    }

    #[test]
    fn host_free_constant_checks_pass() {
        assert!(check_ui_limits_constant().is_ok());
        assert!(check_error_mode_constant().is_ok());
        let env = check_env_has_no_users_path();
        assert!(env.is_ok(), "{env:?}");
        let letters = check_letter_choice_order();
        assert!(letters.is_ok(), "{letters:?}");
    }

    /// A launcher like the ones `python -m venv` writes in the sandbox: a stub, the shebang line with the mapped
    /// drive, and a ZIP tail.
    fn fake_launcher() -> Vec<u8> {
        let mut b = b"MZ-stub".to_vec();
        b.extend_from_slice(b"#!X:\\proj\\.venv\\Scripts\\python.exe\r\n");
        b.extend_from_slice(b"PK\x03\x04zip-data");
        b.extend_from_slice(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        b
    }

    #[test]
    fn run_selftest_never_runs_or_changes_anything_below_workspace() {
        let dist = crate::env_host_tests::project_tmp(&format!("selftest-ws-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dist);
        let _g = crate::env_host_tests::TmpGuard(dist.clone());
        let ws = dist.join("workspace");
        let proj = ws.join("proj");
        let spaced = ws.join("path with spaces");
        let scripts = proj.join(".venv").join("Scripts");
        fs::create_dir_all(&scripts).unwrap();
        fs::create_dir_all(spaced.join(".venv")).unwrap();
        fs::create_dir_all(dist.join("tools").join("python")).unwrap();
        fs::write(dist.join("tools").join("python").join("python.exe"), b"x").unwrap();
        // the planted program: the old relocation rewrote its shebang and then started it
        let pip = scripts.join("pip.exe");
        fs::write(&pip, fake_launcher()).unwrap();
        let cfg = proj.join(".venv").join("pyvenv.cfg");
        fs::write(&cfg, "home = C:\\OLD\\python\r\nversion = 3.12\r\n").unwrap();
        let spaced_cfg = spaced.join(".venv").join("pyvenv.cfg");
        fs::write(&spaced_cfg, "home = C:\\OLD\\python\r\n").unwrap();
        let (pip_before, pip_time) = (fs::read(&pip).unwrap(), fs::metadata(&pip).unwrap().modified().unwrap());

        run_selftest(&dist, false);

        assert_eq!(fs::read(&pip).unwrap(), pip_before, "the launcher is not rewritten");
        assert_eq!(fs::metadata(&pip).unwrap().modified().unwrap(), pip_time, "the launcher is not touched");
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "home = C:\\OLD\\python\r\nversion = 3.12\r\n");
        assert_eq!(fs::read_to_string(&spaced_cfg).unwrap(), "home = C:\\OLD\\python\r\n");
        assert!(!proj.join(".venv").join(".codesbx_needs_recreate").exists());
        assert!(spaced.is_dir(), "a project folder named `path with spaces` survives the self-test");
        let mut names: Vec<_> = fs::read_dir(&ws).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        names.sort();
        assert_eq!(names, ["path with spaces", "proj"], "no folder is added to or removed from workspace\\");
        assert!(!dist.join("sandbox-data").exists(), "sandbox-data is not created any more");
        let left: Vec<_> = fs::read_dir(dist.join("data")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.is_empty(), "the test folder in data\\ is removed again: {left:?}");
    }

    #[test]
    fn the_scratch_folder_is_fresh_and_unique() {
        let dist = crate::env_host_tests::project_tmp(&format!("selftest-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dist);
        let _g = crate::env_host_tests::TmpGuard(dist.clone());
        let a = create_scratch_dir(&dist).unwrap();
        let b = create_scratch_dir(&dist).unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(dist.join("data")) && a.is_dir());
        assert!(fs::create_dir(&a).is_err(), "an existing folder is never reused");
    }
}