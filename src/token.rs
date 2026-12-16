//! Restricted primary token for sandbox processes (M008 Step 1; S23 design).
//!
//! The host's own token is restricted with `CreateRestrictedToken` so that the logon SID
//! (`S-1-5-5-0-x`, `SE_GROUP_LOGON_ID`) becomes deny-only. No restricting SIDs are added and no
//! privileges are removed. `TokenDefaultDacl` is then set so the user, the sandbox AppContainer
//! SID and SYSTEM get `GENERIC_ALL` on objects the sandbox process creates (Electron/Chromium
//! Mojo shared-memory IPC needs this).

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateRestrictedToken,
    GetAce, GetAclInformation, GetSecurityDescriptorDacl, GetSidSubAuthority,
    GetSidSubAuthorityCount, GetTokenInformation, PSID, SID_AND_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE,
    TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenDefaultDacl, TokenElevation, TokenGroups,
    TokenIntegrityLevel, TokenIsAppContainer, TokenUser, TOKEN_USER,
};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_LOGON_ID};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::appcontainer::{OwnedSid, sid_to_string};
use crate::{OwnedHandle, last_win32_error, to_wide};

pub const GROUP_LOGON_ID: u32 = SE_GROUP_LOGON_ID as u32;
pub const GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
pub const GROUP_ENABLED: u32 = SE_GROUP_ENABLED as u32;

/// RAII wrapper for memory that must be released with `LocalFree`.
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Query a variable-length token information class into an 8-byte aligned buffer.
fn token_buf(token: HANDLE, class: i32) -> Result<Vec<u64>, String> {
    let mut len = 0u32;
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &raw mut len) };
    if len == 0 {
        return Err(format!(
            "GetTokenInformation({class}) size query failed: {}",
            last_win32_error()
        ));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8) + 1];
    let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &raw mut len) };
    if ok == 0 {
        return Err(format!("GetTokenInformation({class}) failed: {}", last_win32_error()));
    }
    Ok(buf)
}

/// Open the current process token with the given access.
pub fn open_own_token(access: u32) -> Result<OwnedHandle, String> {
    let mut raw: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut raw) } == 0 {
        return Err(format!("OpenProcessToken failed: {}", last_win32_error()));
    }
    OwnedHandle::from_raw(raw).ok_or_else(|| "OpenProcessToken returned null".to_string())
}

/// True when this process runs elevated (`TokenElevation.TokenIsElevated`, e.g. "Run as administrator").
pub fn current_process_is_elevated() -> Result<bool, String> {
    let token = open_own_token(TOKEN_QUERY)?;
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            (&raw mut elev).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(format!("GetTokenInformation(TokenElevation) failed: {}", last_win32_error()));
    }
    Ok(elev.TokenIsElevated != 0)
}

/// Start of the refusal text of an elevated start; the start dialog finds its own text by it (`quiet::dialog_kind`).
pub const RUNS_AS_ADMIN: &str = "code-sbx does not run as administrator.";

/// Why an elevated (or unknown) start is refused; `None` = fine to start. Fails closed when the check fails.
pub fn elevation_refusal(elevated: Result<bool, String>) -> Option<String> {
    match elevated {
        Ok(false) => None,
        Ok(true) => Some(format!(
            "{RUNS_AS_ADMIN} Close it and start code-sbx.exe normally (not with \"Run as administrator\"). If User \
             Account Control is turned off or you use the built-in Administrator account, every program runs as \
             administrator; use a normal user account."
        )),
        Err(e) => Some(format!(
            "code-sbx could not check whether it runs as administrator, so it does not start ({e})."
        )),
    }
}

/// `(sid string, attributes)` for every entry of `TokenGroups`.
pub fn token_groups(token: HANDLE) -> Result<Vec<(String, u32)>, String> {
    let buf = token_buf(token, TokenGroups)?;
    let tg = unsafe { &*(buf.as_ptr().cast::<TOKEN_GROUPS>()) };
    let mut out = Vec::new();
    for i in 0..tg.GroupCount as usize {
        let g = unsafe { &*tg.Groups.as_ptr().add(i) };
        // SAFETY: the group SIDs point into `buf`, alive here
        out.push((unsafe { sid_to_string(g.Sid) }?, g.Attributes));
    }
    Ok(out)
}

/// The token's user SID as an `S-1-...` string.
pub fn token_user_sid(token: HANDLE) -> Result<String, String> {
    let buf = token_buf(token, TokenUser)?;
    let tu = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    // SAFETY: the user SID points into `buf`, alive here
    unsafe { sid_to_string(tu.User.Sid) }
}

/// The token's logon session LUID (`TokenStatistics.AuthenticationId`) as `(high, low)`.
pub fn token_auth_luid(token: HANDLE) -> Result<(i32, u32), String> {
    let buf = token_buf(token, windows_sys::Win32::Security::TokenStatistics)?;
    let st = unsafe { &*(buf.as_ptr().cast::<windows_sys::Win32::Security::TOKEN_STATISTICS>()) };
    Ok((st.AuthenticationId.HighPart, st.AuthenticationId.LowPart))
}

/// The token's integrity level RID (last sub-authority of the label SID).
pub fn token_integrity_rid(token: HANDLE) -> Result<u32, String> {
    let buf = token_buf(token, TokenIntegrityLevel)?;
    let tml = unsafe { &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let sid = tml.Label.Sid;
    let count = unsafe { *GetSidSubAuthorityCount(sid) };
    if count == 0 {
        return Err("integrity SID has no sub-authority".to_string());
    }
    Ok(unsafe { *GetSidSubAuthority(sid, u32::from(count) - 1) })
}

/// `TokenIsAppContainer` for a token handle.
pub fn token_is_appcontainer(token: &crate::OwnedHandle) -> Result<bool, String> {
    let mut value = 0u32;
    let mut len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenIsAppContainer,
            (&raw mut value).cast(),
            size_of::<u32>() as u32,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation(TokenIsAppContainer) failed: {}",
            last_win32_error()
        ));
    }
    Ok(value != 0)
}

/// `(sid string, access mask)` of every ACCESS_ALLOWED ACE in the token's default DACL.
pub fn default_dacl_entries(token: HANDLE) -> Result<Vec<(String, u32)>, String> {
    let buf = token_buf(token, TokenDefaultDacl)?;
    let info = unsafe { &*(buf.as_ptr().cast::<TOKEN_DEFAULT_DACL>()) };
    if info.DefaultDacl.is_null() {
        return Ok(Vec::new());
    }
    let mut size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(
            info.DefaultDacl,
            (&raw mut size).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(format!("GetAclInformation failed: {}", last_win32_error()));
    }
    let mut out = Vec::new();
    for i in 0..size.AceCount {
        let mut ace: *mut c_void = null_mut();
        if unsafe { GetAce(info.DefaultDacl, i, &raw mut ace) } == 0 {
            return Err(format!("GetAce({i}) failed: {}", last_win32_error()));
        }
        let ace = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
        if ace.Header.AceType != 0 {
            continue;
        }
        let psid = (&raw const ace.SidStart).cast::<c_void>() as PSID;
        // SAFETY: the ACE (and its SID) lies inside the DACL buffer, alive here
        out.push((unsafe { sid_to_string(psid) }?, ace.Mask));
    }
    Ok(out)
}

/// Set `TokenDefaultDacl` to `GENERIC_ALL` for the user, the sandbox AppContainer SID and SYSTEM.
fn set_default_dacl(token: HANDLE, user_sid: &str, ac_sid: &str) -> Result<(), String> {
    let sddl = to_wide(&format!("D:(A;;GA;;;{user_sid})(A;;GA;;;{ac_sid})(A;;GA;;;SY)"));
    let mut sd: *mut c_void = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("default DACL conversion failed: {}", last_win32_error()));
    }
    let sd = LocalMem(sd);
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut acl: *mut ACL = null_mut();
    let got = unsafe {
        GetSecurityDescriptorDacl(sd.0, &raw mut present, &raw mut acl, &raw mut defaulted)
    };
    if got == 0 || present == 0 || acl.is_null() {
        return Err(format!("default DACL extraction failed: {}", last_win32_error()));
    }
    let info = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
    let set = unsafe {
        SetTokenInformation(
            token,
            TokenDefaultDacl,
            (&raw const info).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    if set == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "SetTokenInformation(TokenDefaultDacl) failed: {}",
            crate::format_win32_error(code)
        ));
    }
    Ok(())
}

/// Restricted primary token: the current process token with the logon SID deny-only and the
/// default DACL granting the user and `ac_sid` `GENERIC_ALL`.
pub fn create_restricted_token(ac_sid: &OwnedSid) -> Result<OwnedHandle, String> {
    let own = open_own_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT)?;

    let buf = token_buf(own.as_raw(), TokenGroups)?;
    let tg = unsafe { &*(buf.as_ptr().cast::<TOKEN_GROUPS>()) };
    let logon: Vec<PSID> = (0..tg.GroupCount as usize)
        .map(|i| unsafe { &*tg.Groups.as_ptr().add(i) })
        .filter(|g| g.Attributes & GROUP_LOGON_ID == GROUP_LOGON_ID)
        .map(|g| g.Sid)
        .collect();
    if logon.len() != 1 {
        return Err(format!(
            "expected exactly one logon SID in the host token, found {}",
            logon.len()
        ));
    }
    let disable = [SID_AND_ATTRIBUTES { Sid: logon[0], Attributes: 0 }];

    let mut new: HANDLE = null_mut();
    let ok = unsafe {
        CreateRestrictedToken(own.as_raw(), 0, 1, disable.as_ptr(), 0, null(), 0, null(), &raw mut new)
    };
    if ok == 0 {
        return Err(format!("CreateRestrictedToken failed: {}", last_win32_error()));
    }
    let new = OwnedHandle::from_raw(new).ok_or_else(|| "CreateRestrictedToken returned null".to_string())?;

    let user = token_user_sid(own.as_raw())?;
    set_default_dacl(new.as_raw(), &user, &ac_sid.to_string_sid()?)?;

    let after = token_groups(new.as_raw())?;
    let deny_ok = after
        .iter()
        .filter(|g| g.1 & GROUP_LOGON_ID == GROUP_LOGON_ID)
        .all(|g| g.1 & GROUP_USE_FOR_DENY_ONLY != 0 && g.1 & GROUP_ENABLED == 0);
    if !deny_ok {
        return Err("logon SID is not deny-only in the restricted token".to_string());
    }
    #[cfg(test)]
    let new = apply_test_tweak(new, ac_sid)?;
    Ok(new)
}

/// Host tests only (R1): extra token tweaks, `;`-separated: `maxpriv` (DISABLE_MAX_PRIVILEGE),
/// `il:untrusted`, `restrict:<sid>,<sid>` (restricting SIDs; `ac` = the AppContainer SID).
#[cfg(test)]
static TOKEN_TWEAK_FOR_TESTS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

#[cfg(test)]
pub fn token_tweak_for_tests(s: &str) {
    *TOKEN_TWEAK_FOR_TESTS.lock().unwrap() = s.to_string();
}

#[cfg(test)]
fn apply_test_tweak(mut tok: OwnedHandle, ac_sid: &OwnedSid) -> Result<OwnedHandle, String> {
    let spec = TOKEN_TWEAK_FOR_TESTS.lock().unwrap().clone();
    for part in spec.split(';').filter(|p| !p.is_empty()) {
        if part == "il:untrusted" {
            let sid = crate::appcontainer::sid_from_string("S-1-16-0")?;
            let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: sid.as_psid(), Attributes: 0x20 } };
            let ok = unsafe {
                SetTokenInformation(tok.as_raw(), TokenIntegrityLevel, (&raw const label).cast(), size_of::<TOKEN_MANDATORY_LABEL>() as u32 + 12)
            };
            if ok == 0 {
                return Err(format!("tweak il:untrusted: {}", last_win32_error()));
            }
            continue;
        }
        let (flags, sids): (u32, Vec<OwnedSid>) = if part == "maxpriv" {
            (1, Vec::new())
        } else if let Some(list) = part.strip_prefix("restrict:") {
            let mut v = Vec::new();
            for s in list.split(',') {
                v.push(if s == "ac" { crate::appcontainer::sid_from_string(&ac_sid.to_string_sid()?)? } else { crate::appcontainer::sid_from_string(s)? });
            }
            (0, v)
        } else {
            return Err(format!("unknown tweak {part}"));
        };
        let rs: Vec<SID_AND_ATTRIBUTES> = sids.iter().map(|s| SID_AND_ATTRIBUTES { Sid: s.as_psid(), Attributes: 0 }).collect();
        let mut new: HANDLE = null_mut();
        let ok = unsafe {
            CreateRestrictedToken(tok.as_raw(), flags, 0, null(), 0, null(), rs.len() as u32, if rs.is_empty() { null() } else { rs.as_ptr() }, &raw mut new)
        };
        if ok == 0 {
            return Err(format!("tweak {part}: CreateRestrictedToken {}", last_win32_error()));
        }
        tok = OwnedHandle::from_raw(new).ok_or("null token")?;
    }
    Ok(tok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appcontainer::{ensure_appcontainer_profile, derive_appcontainer_sid};

    #[test]
    fn elevation_refusal_fails_closed() {
        assert_eq!(elevation_refusal(Ok(false)), None);
        assert!(elevation_refusal(Ok(true)).unwrap().contains("does not run as administrator"));
        assert!(elevation_refusal(Err("boom".into())).unwrap().contains("boom"));
    }

    #[test]
    fn elevation_can_be_read() {
        assert!(current_process_is_elevated().is_ok());
    }

    fn sid() -> OwnedSid {
        ensure_appcontainer_profile().expect("profile").0
    }

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        crate::profile_test_lock()
    }

    #[test]
    fn logon_sid_is_deny_only_and_nothing_else_changes() {
        let _g = lock();
        let ac = sid();
        let own = open_own_token(TOKEN_QUERY).unwrap();
        let tok = create_restricted_token(&ac).unwrap();

        let before = token_groups(own.as_raw()).unwrap();
        let after = token_groups(tok.as_raw()).unwrap();
        assert_eq!(before.len(), after.len());
        let mut logon_seen = 0;
        for (sid_b, attr_b) in &before {
            let attr_a = after.iter().find(|g| &g.0 == sid_b).expect("group kept").1;
            if attr_b & GROUP_LOGON_ID == GROUP_LOGON_ID {
                logon_seen += 1;
                assert_ne!(attr_a & GROUP_USE_FOR_DENY_ONLY, 0);
                assert_eq!(attr_a & GROUP_ENABLED, 0);
            } else {
                assert_eq!(*attr_b, attr_a, "group {sid_b} changed");
            }
        }
        assert_eq!(logon_seen, 1);
        assert_eq!(
            token_user_sid(own.as_raw()).unwrap(),
            token_user_sid(tok.as_raw()).unwrap()
        );
        assert_eq!(
            token_integrity_rid(own.as_raw()).unwrap(),
            token_integrity_rid(tok.as_raw()).unwrap()
        );
    }

    #[test]
    fn default_dacl_has_sandbox_and_user_entries() {
        let _g = lock();
        let ac = sid();
        let tok = create_restricted_token(&ac).unwrap();
        let entries = default_dacl_entries(tok.as_raw()).unwrap();
        let ac_str = derive_appcontainer_sid().unwrap().to_string_sid().unwrap();
        let user = token_user_sid(tok.as_raw()).unwrap();
        for want in [&ac_str, &user] {
            let e = entries.iter().find(|e| &e.0 == want).expect("entry present");
            assert_eq!(e.1, 0x1000_0000, "GENERIC_ALL mask for {want}");
        }
    }
}
