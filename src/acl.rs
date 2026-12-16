use std::fs;
use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CONTAINER_INHERIT_ACE,
    CopySid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorSacl, GetTokenInformation, LABEL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SECURITY_DESCRIPTOR_CONTROL, SYSTEM_MANDATORY_LABEL_ACE, TOKEN_QUERY,
    TOKEN_USER, TokenUser, UNPROTECTED_DACL_SECURITY_INFORMATION, WinLowLabelSid,
    WinMediumLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationW, GetVolumePathNameW, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
    VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::appcontainer::OwnedSid;
use crate::{OwnedHandle, last_win32_error, to_wide};

const SE_FILE_OBJECT: i32 = 1;
const SYSTEM_MANDATORY_LABEL_NO_WRITE_UP: u32 = 0x1;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;

/// Access mask for Tier-2 AppContainer `Modify` on `workspace\`.
const AC_MODIFY_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | SYNCHRONIZE;
/// Access mask for Tier-2 AppContainer `RX` on `tools\`.
const AC_RX_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// Full control mask for the current user.
const USER_FULL_MASK: u32 = FILE_ALL_ACCESS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityLevel {
    Low,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirPolicy {
    /// `<CurrentUser>: F`, `CodeSbx.Cmd: Modify (OI|CI)` + Low Mandatory Label
    Workspace,
    /// `<CurrentUser>: F`, `CodeSbx.Cmd: RX (OI|CI)` + Medium Mandatory Label
    Tools,
    /// `<CurrentUser>: F` only (zero `CodeSbx.Cmd` / `ALL APPLICATION PACKAGES`) + Medium Label
    PrivateHost,
}

impl DirPolicy {
    fn ac_mask(self) -> Option<u32> {
        match self {
            DirPolicy::Workspace => Some(AC_MODIFY_MASK),
            DirPolicy::Tools => Some(AC_RX_MASK),
            DirPolicy::PrivateHost => None,
        }
    }

    fn integrity(self) -> IntegrityLevel {
        match self {
            DirPolicy::Workspace => IntegrityLevel::Low,
            DirPolicy::Tools | DirPolicy::PrivateHost => IntegrityLevel::Medium,
        }
    }
}

/// Verify that the volume hosting `path` supports persistent NTFS/ReFS ACLs (`FILE_PERSISTENT_ACLS`).
/// Fails closed on FAT32/exFAT drives.
pub fn check_persistent_acls(path: &Path) -> Result<(), String> {
    let probe = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    };
    let probe_w = to_wide(&probe.to_string_lossy());
    let mut vol_root = [0u16; 260];
    let ok_vp = unsafe { GetVolumePathNameW(probe_w.as_ptr(), vol_root.as_mut_ptr(), vol_root.len() as u32) };
    if ok_vp == 0 {
        return Err(format!(
            "GetVolumePathNameW(`{}`) failed: {}",
            probe.display(),
            last_win32_error()
        ));
    }

    let mut fs_name = [0u16; 64];
    let mut flags = 0u32;
    let ok_vi = unsafe {
        GetVolumeInformationW(
            vol_root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &raw mut flags,
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok_vi == 0 {
        return Err(format!(
            "GetVolumeInformationW(`{}`) failed: {}",
            crate::from_wide(&vol_root),
            last_win32_error()
        ));
    }

    let fs_str = crate::from_wide(&fs_name);
    if (flags & FILE_PERSISTENT_ACLS) == 0 {
        return Err(format!(
            "Drive `{}` uses filesystem `{fs_str}` without FILE_PERSISTENT_ACLS (NTFS/ReFS required for Tier-2 sandbox ACLs; FAT32/exFAT is not supported).",
            crate::from_wide(&vol_root)
        ));
    }
    Ok(())
}

/// Obtain the current process user SID.
pub fn current_user_sid() -> Result<OwnedSid, String> {
    let mut raw_token: HANDLE = null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
    let token = OwnedHandle::from_raw(raw_token)
        .filter(|_| ok != 0)
        .ok_or_else(|| format!("OpenProcessToken failed: {}", last_win32_error()))?;

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token.as_raw(), TokenUser, null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(format!("GetTokenInformation(TokenUser size) failed: {}", last_win32_error()));
    }

    let mut buf = vec![0u8; needed as usize];
    let ok2 = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok2 == 0 {
        return Err(format!("GetTokenInformation(TokenUser) failed: {}", last_win32_error()));
    }

    let tu = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid_len = unsafe { GetLengthSid(tu.User.Sid) };
    let mut sid_buf = vec![0u8; sid_len as usize];
    let ok_copy = unsafe { CopySid(sid_len, sid_buf.as_mut_ptr().cast(), tu.User.Sid) };
    if ok_copy == 0 {
        return Err(format!("CopySid failed: {}", last_win32_error()));
    }

    // Wrap via ConvertStringSidToSidW roundtrip or direct OwnedSid? Let's use sid_to_string -> sid_from_string
    // or expose OwnedSid::from_bytes; roundtrip is 100% safe and clean.
    // SAFETY: sid_buf holds the SID written by CreateWellKnownSid / the caller and lives for the call
    let s = unsafe { crate::appcontainer::sid_to_string(sid_buf.as_ptr() as PSID) }?;
    crate::appcontainer::sid_from_string(&s)
}

fn normalize_dos_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn final_path_from_handle(handle: HANDLE) -> Result<PathBuf, String> {
    let mut buf = [0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
    };
    if len == 0 || len as usize >= buf.len() {
        return Err(format!(
            "GetFinalPathNameByHandleW failed: {}",
            last_win32_error()
        ));
    }
    Ok(PathBuf::from(crate::from_wide(&buf[..len as usize])))
}

fn open_reparse_safe(path: &Path, access: u32, follow_reparse: bool) -> Result<OwnedHandle, String> {
    let wide = to_wide(&path.to_string_lossy());
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if !follow_reparse {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW(`{}`) failed: {}", path.display(), last_win32_error()))
}

fn check_reparse_inside_root(path: &Path, canonical_root: &str) -> Result<(), String> {
    let resolved_h = open_reparse_safe(path, 0, true).map_err(|e| {
        format!(
            "Reparse point `{}` could not be safely resolved: {e}",
            path.display()
        )
    })?;
    let resolved = normalize_dos_path(&final_path_from_handle(resolved_h.as_raw())?);
    let inside =
        resolved == canonical_root || resolved.starts_with(&format!("{canonical_root}\\"));
    if !inside {
        return Err(format!(
            "Refusing reparse point escape: `{}` resolves to `{resolved}` outside `{canonical_root}`",
            path.display()
        ));
    }
    Ok(())
}

/// The allowed root itself must be a real folder: a junction there would move the whole workspace.
fn refuse_linked_root(root_handle: HANDLE, root: &Path) -> Result<(), String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(root_handle, &raw mut info) } == 0 {
        return Err(format!(
            "GetFileInformationByHandle(`{}`) failed: {}",
            root.display(),
            last_win32_error()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing `{}`: it is a link (reparse point); projects must live in the real workspace folder",
            root.display()
        ));
    }
    Ok(())
}

/// Verify that `target` (and any reparse points inside it) does not escape `allowed_root`.
/// Uses `read_dir` entry attributes so regular non-reparse files never incur `CreateFileW` calls.
pub fn validate_no_escaping_reparse_points(target: &Path, allowed_root: &Path) -> Result<(), String> {
    let root_handle = open_reparse_safe(allowed_root, 0, false)?;
    refuse_linked_root(root_handle.as_raw(), allowed_root)?;
    let canonical_root = normalize_dos_path(&final_path_from_handle(root_handle.as_raw())?);

    let target_h = open_reparse_safe(target, 0, false)?;
    let mut target_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(target_h.as_raw(), &raw mut target_info) };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandle(`{}`) failed: {}",
            target.display(),
            last_win32_error()
        ));
    }
    if (target_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        check_reparse_inside_root(target, &canonical_root)?;
        return Ok(());
    }
    drop(target_h);

    if !target.is_dir() {
        return Ok(());
    }

    let mut stack = vec![target.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = fs::read_dir(&cur)
            .map_err(|e| format!("read_dir(`{}`) failed: {e}", cur.display()))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| format!("read_dir entry in `{}` failed: {e}", cur.display()))?;
            let path = entry.path();
            let meta = entry
                .metadata()
                .map_err(|e| format!("metadata(`{}`) failed: {e}", path.display()))?;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                check_reparse_inside_root(&path, &canonical_root)?;
                // Do not recurse into reparse-point directories that stay inside.
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

/// Fast (< 2 ms) inheritance check for a project directory inside `workspace_root`:
/// verifies `project_dir` itself is not an escaping reparse point and clears `SE_DACL_PROTECTED`
/// (`UNPROTECTED_DACL_SECURITY_INFORMATION`) if the folder was drag-moved onto the volume.
/// Returns `Ok(true)` if `SE_DACL_PROTECTED` was cleared, `Ok(false)` if already inheriting.
pub fn heal_project_inheritance(project_dir: &Path, workspace_root: &Path) -> Result<bool, String> {
    let ws_h = open_reparse_safe(workspace_root, 0, false)?;
    refuse_linked_root(ws_h.as_raw(), workspace_root)?;
    let canon_ws = normalize_dos_path(&final_path_from_handle(ws_h.as_raw())?);

    let handle = open_reparse_safe(project_dir, READ_CONTROL | WRITE_DAC, false)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle.as_raw(), &raw mut info) };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandle(`{}`) failed: {}",
            project_dir.display(),
            last_win32_error()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        check_reparse_inside_root(project_dir, &canon_ws)?;
    }
    let canon_proj = normalize_dos_path(&final_path_from_handle(handle.as_raw())?);
    if canon_proj != canon_ws && !canon_proj.starts_with(&format!("{canon_ws}\\")) {
        return Err(format!(
            "Project directory `{}` resolved to `{canon_proj}` outside `{canon_ws}`",
            project_dir.display()
        ));
    }

    let mut existing_dacl: *mut ACL = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    let rc_get = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut existing_dacl,
            null_mut(),
            &raw mut raw_sd,
        )
    };
    if rc_get != 0 {
        return Err(format!(
            "GetSecurityInfo(`{}`) failed: {}",
            project_dir.display(),
            crate::format_win32_error(rc_get)
        ));
    }
    let _sd_guard = SecurityDescGuard(raw_sd);

    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut revision = 0u32;
    if !raw_sd.is_null()
        && unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorControl(
                raw_sd,
                &raw mut control,
                &raw mut revision,
            )
        } != 0
        && (control & SE_DACL_PROTECTED) != 0
    {
        let rc_set = unsafe {
            SetSecurityInfo(
                handle.as_raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                existing_dacl,
                null_mut(),
            )
        };
        if rc_set != 0 {
            return Err(format!(
                "SetSecurityInfo(UNPROTECTED_DACL `{}`) failed: {}",
                project_dir.display(),
                crate::format_win32_error(rc_set)
            ));
        }
        return Ok(true);
    }

    Ok(false)
}

struct SecurityDescGuard(PSECURITY_DESCRIPTOR);
impl Drop for SecurityDescGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct LocalAclGuard(*mut ACL);
impl Drop for LocalAclGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}

fn dacl_matches(
    dacl: *mut ACL,
    user_sid: PSID,
    ac_sid: PSID,
    expected_ac_mask: Option<u32>,
) -> bool {
    if dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return false;
    }

    let expected_count = if expected_ac_mask.is_some() { 2 } else { 1 };
    if info.AceCount != expected_count {
        return false;
    }

    let mut found_user = false;
    let mut found_ac = expected_ac_mask.is_none();
    let required_inherit = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;

    for i in 0..info.AceCount {
        let mut ace_ptr: *mut std::ffi::c_void = null_mut();
        if unsafe { GetAce(dacl, i, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return false;
        }
        let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE {
            return false;
        }
        if (ace.Header.AceFlags & required_inherit) != required_inherit {
            return false;
        }
        let sid_ptr = (&raw const ace.SidStart) as PSID;
        if unsafe { EqualSid(sid_ptr, user_sid) } != 0 {
            if ace.Mask == USER_FULL_MASK || ace.Mask == GENERIC_ALL {
                found_user = true;
            }
        } else if let Some(ac_mask) = expected_ac_mask {
            if unsafe { EqualSid(sid_ptr, ac_sid) } != 0 {
                let rx_equiv = GENERIC_READ | GENERIC_EXECUTE;
                if ace.Mask == ac_mask
                    || (ac_mask == AC_RX_MASK && ace.Mask == rx_equiv)
                {
                    found_ac = true;
                }
            }
        }
    }

    found_user && found_ac
}

fn sacl_label_matches(sacl: *mut ACL, expected_level: IntegrityLevel) -> bool {
    if sacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(
            sacl,
            (&raw mut info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 || info.AceCount == 0 {
        return false;
    }

    let target_sid = match expected_level {
        IntegrityLevel::Low => OwnedSid::well_known(WinLowLabelSid),
        IntegrityLevel::Medium => OwnedSid::well_known(WinMediumLabelSid),
    };
    let Ok(target_sid) = target_sid else {
        return false;
    };

    let required_inherit = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
    for i in 0..info.AceCount {
        let mut ace_ptr: *mut std::ffi::c_void = null_mut();
        if unsafe { GetAce(sacl, i, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        let ace = unsafe { &*(ace_ptr.cast::<SYSTEM_MANDATORY_LABEL_ACE>()) };
        if ace.Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE
            && (ace.Header.AceFlags & required_inherit) == required_inherit
            && (ace.Mask & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP) != 0
        {
            let sid_ptr = (&raw const ace.SidStart) as PSID;
            if unsafe { EqualSid(sid_ptr, target_sid.as_psid()) } != 0 {
                return true;
            }
        }
    }
    false
}

fn build_mandatory_label_sddl(level: IntegrityLevel) -> &'static str {
    match level {
        IntegrityLevel::Low => "S:(ML;OICI;NW;;;LW)",
        IntegrityLevel::Medium => "S:(ML;OICI;NW;;;ME)",
    }
}

/// Apply the exact Tier-2-Only DACL and Mandatory Integrity Label idempotently to `target_dir`.
/// Rejects reparse-point escapes outside `dist_root`.
pub fn apply_dir_policy(
    target_dir: &Path,
    dist_root: &Path,
    policy: DirPolicy,
    user_sid: &OwnedSid,
    ac_sid: &OwnedSid,
) -> Result<bool, String> {
    fs::create_dir_all(target_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", target_dir.display()))?;

    validate_no_escaping_reparse_points(target_dir, dist_root)?;

    let handle = open_reparse_safe(
        target_dir,
        READ_CONTROL | WRITE_DAC,
        false,
    )?;

    // Verify the opened handle's final path is inside `dist_root`.
    let root_h = open_reparse_safe(dist_root, 0, false)?;
    let canon_root = normalize_dos_path(&final_path_from_handle(root_h.as_raw())?);
    let canon_target = normalize_dos_path(&final_path_from_handle(handle.as_raw())?);
    if canon_target != canon_root && !canon_target.starts_with(&format!("{canon_root}\\")) {
        return Err(format!(
            "Target `{}` resolved to `{canon_target}` outside `{canon_root}`",
            target_dir.display()
        ));
    }

    // Check existing DACL & SACL for idempotency.
    let mut existing_dacl: *mut ACL = null_mut();
    let mut existing_sacl: *mut ACL = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    let rc_get = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut existing_dacl,
            &raw mut existing_sacl,
            &raw mut raw_sd,
        )
    };
    let _sd_guard = SecurityDescGuard(raw_sd);

    let mut dacl_protected = false;
    if rc_get == 0 && !raw_sd.is_null() {
        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        unsafe {
            if windows_sys::Win32::Security::GetSecurityDescriptorControl(
                raw_sd,
                &raw mut control,
                &raw mut revision,
            ) != 0
            {
                dacl_protected = (control & SE_DACL_PROTECTED) != 0;
            }
        }
    }

    if rc_get == 0
        && dacl_protected
        && dacl_matches(
            existing_dacl,
            user_sid.as_psid(),
            ac_sid.as_psid(),
            policy.ac_mask(),
        )
        && sacl_label_matches(existing_sacl, policy.integrity())
    {
        return Ok(false);
    }

    // Build new DACL via SetEntriesInAclW.
    let mut entries = Vec::new();
    entries.push(EXPLICIT_ACCESS_W {
        grfAccessPermissions: USER_FULL_MASK,
        grfAccessMode: SET_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: user_sid.as_psid().cast(),
        },
    });

    if let Some(ac_mask) = policy.ac_mask() {
        entries.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: ac_mask,
            grfAccessMode: SET_ACCESS,
            grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: ac_sid.as_psid().cast(),
            },
        });
    }

    let mut new_dacl: *mut ACL = null_mut();
    let rc_acl = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            null_mut(),
            &raw mut new_dacl,
        )
    };
    if rc_acl != 0 {
        return Err(format!(
            "SetEntriesInAclW(`{}`) failed: {}",
            target_dir.display(),
            crate::format_win32_error(rc_acl)
        ));
    }
    let _dacl_guard = LocalAclGuard(new_dacl);

    // Build SACL with Mandatory Integrity Label via SDDL.
    let sddl_w = to_wide(build_mandatory_label_sddl(policy.integrity()));
    let mut label_sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok_sddl = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1, // SDDL_REVISION_1
            &raw mut label_sd,
            null_mut(),
        )
    };
    if ok_sddl == 0 {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            last_win32_error()
        ));
    }
    let _label_sd_guard = SecurityDescGuard(label_sd);

    let mut sacl_present = 0;
    let mut new_sacl: *mut ACL = null_mut();
    let mut sacl_defaulted = 0;
    let ok_sacl = unsafe {
        GetSecurityDescriptorSacl(
            label_sd,
            &raw mut sacl_present,
            &raw mut new_sacl,
            &raw mut sacl_defaulted,
        )
    };
    if ok_sacl == 0 || sacl_present == 0 || new_sacl.is_null() {
        return Err(format!(
            "GetSecurityDescriptorSacl failed: {}",
            last_win32_error()
        ));
    }

    let rc_dacl = unsafe {
        SetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if rc_dacl != 0 {
        return Err(format!(
            "SetSecurityInfo(DACL `{}`) failed: {}",
            target_dir.display(),
            crate::format_win32_error(rc_dacl)
        ));
    }
    drop(handle);

    // Now that `<CurrentUser>: F` is granted, reopen with READ_CONTROL | WRITE_OWNER to stamp the Mandatory Label.
    let label_handle = open_reparse_safe(target_dir, READ_CONTROL | WRITE_OWNER, false)?;
    let rc_label = unsafe {
        SetSecurityInfo(
            label_handle.as_raw(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            new_sacl,
        )
    };
    if rc_label != 0 {
        return Err(format!(
            "SetSecurityInfo(LABEL `{}`) failed: {}",
            target_dir.display(),
            crate::format_win32_error(rc_label)
        ));
    }

    Ok(true)
}

/// Apply the complete Tier-2-Only ACL & integrity-label matrix to `dist_root`.
pub fn stamp_dist_acls(dist_root: &Path, ac_sid: &OwnedSid) -> Result<(), String> {
    check_persistent_acls(dist_root)?;
    check_dist_root(dist_root)?;
    let user_sid = current_user_sid()?;

    apply_dir_policy(&dist_root.join("workspace"), dist_root, DirPolicy::Workspace, &user_sid, ac_sid)?;
    apply_dir_policy(&dist_root.join("tools"), dist_root, DirPolicy::Tools, &user_sid, ac_sid)?;
    apply_dir_policy(&dist_root.join("data"), dist_root, DirPolicy::PrivateHost, &user_sid, ac_sid)?;
    // The sandbox profile (TEMP, APPDATA, HOME, git config) is the one writable place under `data`.
    apply_dir_policy(
        &dist_root.join("data").join("sandbox-home"),
        dist_root,
        DirPolicy::Workspace,
        &user_sid,
        ac_sid,
    )?;
    stamp_root_items(dist_root, &user_sid)?;
    Ok(())
}

/// The dist folders with their own policy above (never stamped here).
const POLICY_DIRS: [&str; 3] = ["workspace", "tools", "data"];

/// H4: the only dist-root items that get the host-only DACL (lower case): the exe, the config, the
/// branding and download cache folders and the files the release package ships (scripts\package.py).
/// Anything else in the root is left alone.
const ROOT_ITEMS: [&str; 15] = [
    "code-sbx.exe",
    "setup.bat",
    "diagnose.bat",
    "updater.bat",
    "code-sbx.old.exe",
    "sandbox.toml",
    "sandbox.local.toml",
    "branding",
    ".cache",
    "readme.md",
    "security.md",
    "contributing.md",
    "license",
    "notice",
    "third_party_notices.txt",
];

/// The dist root must be a real folder (not a symlink or junction) below a drive root. Returns its
/// normalized final path.
fn check_dist_root(dist_root: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(dist_root).map_err(|e| format!("cannot inspect the code-sbx folder `{}` ({e})", dist_root.display()))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        let target = open_reparse_safe(dist_root, 0, true)
            .and_then(|h| final_path_from_handle(h.as_raw()))
            .map_or_else(|_| "an unknown place".to_string(), |p| format!("`{}`", p.display()));
        return Err(format!(
            "the code-sbx folder `{}` is a link (symlink or junction) to {target}; start code-sbx.exe from the real folder",
            dist_root.display()
        ));
    }
    let h = open_reparse_safe(dist_root, 0, false)?;
    let canon = normalize_dos_path(&final_path_from_handle(h.as_raw())?);
    if canon.split('\\').filter(|s| !s.is_empty()).count() < 2 {
        return Err(format!(
            "code-sbx cannot run from the root of a drive (`{}`): its permissions would apply to the whole drive; \
             put code-sbx in its own folder, e.g. under your user profile",
            dist_root.display()
        ));
    }
    Ok(canon)
}

/// H4 (shared PC): the dist root itself and the allow-listed items in it (`ROOT_ITEMS`; for the two
/// folders also everything inside them) get a protected DACL with only the current user, SYSTEM and
/// Administrators (full control), so another local user cannot replace the exe, plant a DLL beside
/// it, edit the config or swap a cached archive. Unknown items are left alone (one line names how
/// many). Every change is made per item on a handle opened with FILE_FLAG_OPEN_REPARSE_POINT and
/// without propagation (SetKernelObjectSecurity), so no link is ever followed, also not one planted
/// after a check. Reparse points are skipped. Idempotent (an exact match is left alone). The policy
/// folders keep their own protected DACLs (the sandbox grants on `tools\` and the others are
/// unaffected). Returns the number of unknown items left alone.
fn stamp_root_items(dist_root: &Path, user_sid: &OwnedSid) -> Result<usize, String> {
    let canon_root = check_dist_root(dist_root)?;
    let system = OwnedSid::well_known(windows_sys::Win32::Security::WinLocalSystemSid)?;
    let admins = OwnedSid::well_known(windows_sys::Win32::Security::WinBuiltinAdministratorsSid)?;
    let sids = [user_sid, &system, &admins];
    let mut unknown = 0usize;
    let entries = fs::read_dir(dist_root).map_err(|e| format!("read_dir(`{}`) failed: {e}", dist_root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry in `{}` failed: {e}", dist_root.display()))?;
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if POLICY_DIRS.contains(&name.as_str()) {
            continue;
        }
        if !ROOT_ITEMS.contains(&name.as_str()) {
            unknown += 1;
            continue;
        }
        stamp_tree(&entry.path(), &canon_root, &sids)?;
    }
    apply_host_only(dist_root, &canon_root, &sids)?;
    if unknown > 0 {
        eprintln!("code-sbx: {unknown} unknown item(s) in the code-sbx folder were left alone (permissions not changed)");
    }
    Ok(unknown)
}

/// `apply_host_only` on `path` and, for a real folder, on everything inside it. Links are skipped.
fn stamp_tree(path: &Path, canon_root: &str, sids: &[&OwnedSid; 3]) -> Result<(), String> {
    if apply_host_only(path, canon_root, sids)? == Stamp::Link {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("metadata(`{}`) failed: {e}", path.display()))?;
    if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(());
    }
    for entry in fs::read_dir(path).map_err(|e| format!("read_dir(`{}`) failed: {e}", path.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry in `{}` failed: {e}", path.display()))?;
        stamp_tree(&entry.path(), canon_root, sids)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Stamp {
    Changed,
    Unchanged,
    /// a reparse point: not touched
    Link,
}

/// Protected DACL `sids` = full control (`OI|CI` on folders) on `target` itself, which must resolve
/// to `canon_root` or below it. The handle is opened with FILE_FLAG_OPEN_REPARSE_POINT (a link is
/// reported, never followed) and the DACL is set without propagation to children.
fn apply_host_only(target: &Path, canon_root: &str, sids: &[&OwnedSid; 3]) -> Result<Stamp, String> {
    let wide = to_wide(&target.to_string_lossy());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    let Some(handle) = OwnedHandle::from_raw(raw) else {
        let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
            return Err(format!(
                "cannot protect `{}`: access denied (you are not its owner and may not change its permissions). \
                 Move the code-sbx folder to a folder you own, e.g. under your user profile, or ask the owner of \
                 the folder to give it to you",
                target.display()
            ));
        }
        return Err(format!("CreateFileW(`{}`) failed: {}", target.display(), crate::format_win32_error(code)));
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &raw mut info) } == 0 {
        return Err(format!("GetFileInformationByHandle(`{}`) failed: {}", target.display(), last_win32_error()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Ok(Stamp::Link);
    }
    let is_dir = (info.dwFileAttributes & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY) != 0;
    let canon = normalize_dos_path(&final_path_from_handle(handle.as_raw())?);
    if canon != canon_root && !canon.starts_with(&format!("{canon_root}\\")) {
        return Err(format!("Target `{}` resolved to `{canon}` outside `{canon_root}`", target.display()));
    }
    let inherit = if is_dir { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };

    let mut existing: *mut ACL = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    let rc_get = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut existing,
            null_mut(),
            &raw mut raw_sd,
        )
    };
    let _sd_guard = SecurityDescGuard(raw_sd);
    if rc_get == 0 && !raw_sd.is_null() {
        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        let protected = unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorControl(raw_sd, &raw mut control, &raw mut revision)
        } != 0
            && (control & SE_DACL_PROTECTED) != 0;
        if protected && host_only_dacl_matches(existing, sids, inherit as u8) {
            return Ok(Stamp::Unchanged);
        }
    }

    let entries: Vec<EXPLICIT_ACCESS_W> = sids
        .iter()
        .map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: USER_FULL_MASK,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inherit,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid.as_psid().cast(),
            },
        })
        .collect();
    let mut new_dacl: *mut ACL = null_mut();
    let rc_acl = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), null_mut(), &raw mut new_dacl) };
    if rc_acl != 0 {
        return Err(format!("SetEntriesInAclW(`{}`) failed: {}", target.display(), crate::format_win32_error(rc_acl)));
    }
    let _dacl_guard = LocalAclGuard(new_dacl);
    use windows_sys::Win32::Security::{
        InitializeSecurityDescriptor, SECURITY_DESCRIPTOR, SetKernelObjectSecurity, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl,
    };
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let psd: PSECURITY_DESCRIPTOR = (&raw mut sd).cast();
    let ok = unsafe {
        InitializeSecurityDescriptor(psd, 1) != 0
            && SetSecurityDescriptorDacl(psd, 1, new_dacl, 0) != 0
            && SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
            // no propagation to children (unlike SetSecurityInfo), so no link below can be followed
            && SetKernelObjectSecurity(handle.as_raw(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, psd) != 0
    };
    if !ok {
        return Err(format!("setting the DACL of `{}` failed: {}", target.display(), last_win32_error()));
    }
    Ok(Stamp::Changed)
}

/// Exactly one full-control allow ACE per SID in `sids`, each with exactly the `inherit` flags.
fn host_only_dacl_matches(dacl: *mut ACL, sids: &[&OwnedSid; 3], inherit: u8) -> bool {
    if dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(dacl, (&raw mut info).cast(), size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation)
    };
    if ok == 0 || info.AceCount as usize != sids.len() {
        return false;
    }
    let mut seen = [false; 3];
    for i in 0..info.AceCount {
        let mut ace_ptr: *mut std::ffi::c_void = null_mut();
        if unsafe { GetAce(dacl, i, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return false;
        }
        let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE
            || ace.Header.AceFlags != inherit
            || (ace.Mask != USER_FULL_MASK && ace.Mask != GENERIC_ALL)
        {
            return false;
        }
        let sid_ptr = (&raw const ace.SidStart) as PSID;
        match sids.iter().position(|s| unsafe { EqualSid(sid_ptr, s.as_psid()) } != 0) {
            Some(k) if !seen[k] => seen[k] = true,
            _ => return false,
        }
    }
    seen.iter().all(|s| *s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_host_tests::{TmpGuard, project_tmp};

    /// DACL of `p` as stored (the link itself for a reparse point). Raw query: GetSecurityInfo would
    /// re-derive the inherited entries of an item from its parent's current DACL, which shows changes
    /// that are not on disk.
    fn dacl_sddl(p: &Path) -> String {
        let h = open_reparse_safe(p, READ_CONTROL, false).unwrap();
        let mut need = 0u32;
        unsafe { windows_sys::Win32::Security::GetKernelObjectSecurity(h.as_raw(), DACL_SECURITY_INFORMATION, null_mut(), 0, &raw mut need) };
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let sd: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast();
        let ok = unsafe { windows_sys::Win32::Security::GetKernelObjectSecurity(h.as_raw(), DACL_SECURITY_INFORMATION, sd, need, &raw mut need) };
        assert_ne!(ok, 0);
        sd_to_sddl(sd)
    }

    /// DACL part of `sd` as SDDL, in the form Windows renders it.
    fn sd_to_sddl(sd: PSECURITY_DESCRIPTOR) -> String {
        let mut s: *mut u16 = null_mut();
        let ok = unsafe {
            windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                DACL_SECURITY_INFORMATION,
                &raw mut s,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        let len = (0..).take_while(|&i| unsafe { *s.add(i) } != 0).count();
        let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, len) });
        unsafe { LocalFree(s.cast()) };
        out
    }

    /// An expected DACL SDDL in the form Windows renders it: a SID with an SDDL alias (e.g. the built-in
    /// Administrator, RID 500, as `LA`) comes back as the alias, so round-trip the string.
    fn normalize_sddl(sddl: &str) -> String {
        let w = to_wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                1,
                &raw mut sd,
                null_mut(),
            )
        };
        assert_ne!(ok, 0, "parse {sddl}");
        let out = sd_to_sddl(sd);
        unsafe { LocalFree(sd.cast()) };
        out
    }

    #[test]
    fn a_linked_allowed_root_is_refused() {
        let root = project_tmp(&format!("acl-linkroot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _g = TmpGuard(root.clone());
        let real = root.join("real");
        fs::create_dir_all(real.join("p")).unwrap();
        let link = root.join("ws-link");
        assert!(crate::safefs::test_support::junction(&link, &real));
        validate_no_escaping_reparse_points(&real.join("p"), &real).unwrap();
        for e in [
            validate_no_escaping_reparse_points(&link.join("p"), &link).unwrap_err(),
            heal_project_inheritance(&link.join("p"), &link).unwrap_err(),
        ] {
            assert!(e.contains("is a link") && e.contains("real workspace folder"), "{e}");
        }
        let _ = fs::remove_dir(&link);
    }

    #[test]
    fn root_items_get_a_protected_host_only_dacl_and_the_rest_is_left_alone() {
        let root = project_tmp(&format!("acl-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _g = TmpGuard(root.clone());
        let outside = project_tmp(&format!("acl-root-outside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        let _g2 = TmpGuard(outside.clone());
        let dist = root.join("dist");
        for d in ["branding", ".cache\\sub", "tools", "data", "my-stuff"] {
            fs::create_dir_all(dist.join(d)).unwrap();
        }
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("o.txt"), "o").unwrap();
        for f in [
            "code-sbx.exe",
            "sandbox.toml",
            "sandbox.local.toml",
            "README.md",
            "LICENSE",
            "branding\\icon.ico",
            ".cache\\python.tar.gz",
            ".cache\\sub\\x.zip",
            "tools\\t.txt",
            "notes.txt",
            "my-stuff\\a.txt",
        ] {
            fs::write(dist.join(f), "x").unwrap();
        }
        // links planted inside an allow-listed folder and in the root are never followed
        assert!(crate::safefs::test_support::junction(&dist.join(".cache").join("j"), &outside));
        assert!(crate::safefs::test_support::junction(&dist.join("docs"), &outside));
        let user = current_user_sid().unwrap();
        let before: Vec<String> =
            ["tools", "notes.txt", "my-stuff", "my-stuff\\a.txt"].iter().map(|p| dacl_sddl(&dist.join(p))).collect();
        let outside_before = (dacl_sddl(&outside), dacl_sddl(&outside.join("o.txt")));

        assert_eq!(stamp_root_items(&dist, &user).unwrap(), 3, "notes.txt, my-stuff and docs are unknown");
        let u = user.to_string_sid().unwrap();
        let want_dir = normalize_sddl(&format!("D:P(A;OICI;FA;;;{u})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        let want_file = normalize_sddl(&format!("D:P(A;;FA;;;{u})(A;;FA;;;SY)(A;;FA;;;BA)"));
        for d in ["", "branding", ".cache", ".cache\\sub"] {
            assert_eq!(dacl_sddl(&dist.join(d)), want_dir, "{d}");
        }
        for f in ["code-sbx.exe", "sandbox.toml", "sandbox.local.toml", "README.md", "LICENSE", "branding\\icon.ico", ".cache\\python.tar.gz", ".cache\\sub\\x.zip"] {
            assert_eq!(dacl_sddl(&dist.join(f)), want_file, "{f}");
        }
        // unknown items, a policy folder and everything behind the links are untouched
        let after: Vec<String> =
            ["tools", "notes.txt", "my-stuff", "my-stuff\\a.txt"].iter().map(|p| dacl_sddl(&dist.join(p))).collect();
        assert_eq!(after, before);
        assert_eq!((dacl_sddl(&outside), dacl_sddl(&outside.join("o.txt"))), outside_before);
        // idempotent
        stamp_root_items(&dist, &user).unwrap();
        assert_eq!(dacl_sddl(&dist.join("code-sbx.exe")), want_file);
        assert_eq!(dacl_sddl(&dist), want_dir);
        let _ = fs::remove_dir(dist.join(".cache").join("j"));
        let _ = fs::remove_dir(dist.join("docs"));

        // a linked dist root and a drive root are refused with a clear message
        let link = root.join("dist-link");
        assert!(crate::safefs::test_support::junction(&link, &dist));
        let e = stamp_root_items(&link, &user).unwrap_err();
        assert!(e.contains("is a link") && e.contains("real folder"), "{e}");
        let _ = fs::remove_dir(&link);
        let drive = format!("{}\\", &dist.to_string_lossy()[..2]);
        let e = check_dist_root(Path::new(&drive)).unwrap_err();
        assert!(e.contains("root of a drive"), "{e}");
    }
}
