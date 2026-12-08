use std::mem::size_of;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, LocalFree, S_OK,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, FreeSid, PSID, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, WinCapabilityInternetClientSid,
};
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    EXTENDED_STARTUPINFO_PRESENT,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::job::ProcThreadAttrList;
use crate::{OwnedHandle, format_win32_error, last_win32_error, to_wide};

pub const APPCONTAINER_NAME: &str = "CodeSbx.Cmd";

const HRESULT_ALREADY_EXISTS: i32 = 0x80070000u32 as i32 | ERROR_ALREADY_EXISTS as i32;
const HRESULT_FILE_NOT_FOUND: i32 = 0x80070000u32 as i32 | ERROR_FILE_NOT_FOUND as i32;
const HRESULT_NOT_FOUND: i32 = 0x80070490u32 as i32;

enum SidBacking {
    FreeSid(PSID),
    LocalFree(PSID),
    OwnedBuf(Vec<u8>),
}

/// RAII wrapper for a Win32 `PSID` that frees it with the matching allocator on drop.
pub struct OwnedSid(SidBacking);

impl OwnedSid {
    pub fn from_free_sid(psid: PSID) -> Result<Self, String> {
        if psid.is_null() {
            return Err("received null PSID".to_string());
        }
        Ok(Self(SidBacking::FreeSid(psid)))
    }

    pub fn from_local_free(psid: PSID) -> Result<Self, String> {
        if psid.is_null() {
            return Err("received null PSID".to_string());
        }
        Ok(Self(SidBacking::LocalFree(psid)))
    }

    pub fn well_known(sid_type: i32) -> Result<Self, String> {
        let mut buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = buf.len() as u32;
        let ok = unsafe { CreateWellKnownSid(sid_type, null_mut(), buf.as_mut_ptr().cast(), &raw mut size) };
        if ok == 0 {
            return Err(format!(
                "CreateWellKnownSid({sid_type}) failed: {}",
                last_win32_error()
            ));
        }
        buf.truncate(size as usize);
        Ok(Self(SidBacking::OwnedBuf(buf)))
    }

    pub fn as_psid(&self) -> PSID {
        match &self.0 {
            SidBacking::FreeSid(p) | SidBacking::LocalFree(p) => *p,
            SidBacking::OwnedBuf(buf) => buf.as_ptr() as PSID,
        }
    }

    pub fn to_string_sid(&self) -> Result<String, String> {
        // SAFETY: the SID is owned by self and alive for the call
        unsafe { sid_to_string(self.as_psid()) }
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        match &mut self.0 {
            SidBacking::FreeSid(p) if !p.is_null() => unsafe {
                FreeSid(*p);
            },
            SidBacking::LocalFree(p) if !p.is_null() => unsafe {
                LocalFree(*p);
            },
            _ => {}
        }
    }
}

/// Convert a `PSID` into its `S-1-...` string form.
///
/// # Safety
/// `psid` must point to a valid SID that stays alive for the call.
pub unsafe fn sid_to_string(psid: PSID) -> Result<String, String> {
    let mut wide_ptr: *mut u16 = null_mut();
    let ok = unsafe { ConvertSidToStringSidW(psid, &raw mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return Err(format!("ConvertSidToStringSidW failed: {}", last_win32_error()));
    }
    let len = unsafe {
        let mut n = 0usize;
        while *wide_ptr.add(n) != 0 {
            n += 1;
        }
        n
    };
    let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
    let s = String::from_utf16_lossy(slice);
    unsafe {
        LocalFree(wide_ptr.cast());
    }
    Ok(s)
}

/// Parse an `S-1-...` string SID via `ConvertStringSidToSidW`.
pub fn sid_from_string(sid_str: &str) -> Result<OwnedSid, String> {
    let wide = to_wide(sid_str);
    let mut psid: PSID = null_mut();
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &raw mut psid) };
    if ok == 0 {
        return Err(format!(
            "ConvertStringSidToSidW(`{sid_str}`) failed: {}",
            last_win32_error()
        ));
    }
    OwnedSid::from_local_free(psid)
}

/// Derive the `CodeSbx.Cmd` AppContainer SID without creating a profile.
pub fn derive_appcontainer_sid() -> Result<OwnedSid, String> {
    let name = to_wide(APPCONTAINER_NAME);
    let mut psid: PSID = null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut psid) };
    if hr != S_OK {
        return Err(format!(
            "DeriveAppContainerSidFromAppContainerName(`{APPCONTAINER_NAME}`) failed: {}",
            format_win32_error(hr as u32)
        ));
    }
    OwnedSid::from_free_sid(psid)
}

/// Ensure the `CodeSbx.Cmd` AppContainer profile exists in `HKCU` (zero Admin rights required).
/// Returns `(sid, created_now)`.
pub fn ensure_appcontainer_profile() -> Result<(OwnedSid, bool), String> {
    let name = to_wide(APPCONTAINER_NAME);
    let display = to_wide("code-sbx Command Sandbox");
    let desc = to_wide("Tier-2 AppContainer profile for code-sbx sandboxed commands");
    let mut psid: PSID = null_mut();

    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            desc.as_ptr(),
            null(),
            0,
            &raw mut psid,
        )
    };
    if hr == S_OK {
        return Ok((OwnedSid::from_free_sid(psid)?, true));
    }
    if hr == HRESULT_ALREADY_EXISTS {
        return Ok((derive_appcontainer_sid()?, false));
    }
    // CreateAppContainerProfile can return E_UNEXPECTED (0x8000FFFF) when the profile is being
    // created concurrently; only that case falls back to the derived SID. Any other error is real
    // (deriving the SID never needs the profile, so a broad fallback would hide failures).
    if hr as u32 == 0x8000_FFFF {
        return Ok((derive_appcontainer_sid()?, false));
    }
    Err(format!(
        "CreateAppContainerProfile(`{APPCONTAINER_NAME}`) failed: {}",
        format_win32_error(hr as u32)
    ))
}

/// Delete the `CodeSbx.Cmd` AppContainer profile from `HKCU`.
/// Returns `Ok(true)` if deleted, `Ok(false)` if it was already absent.
pub fn delete_appcontainer_profile() -> Result<bool, String> {
    let name = to_wide(APPCONTAINER_NAME);
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if hr == S_OK {
        Ok(true)
    } else if hr == HRESULT_FILE_NOT_FOUND || hr == HRESULT_NOT_FOUND {
        Ok(false)
    } else {
        Err(format!(
            "DeleteAppContainerProfile(`{APPCONTAINER_NAME}`) failed: {}",
            format_win32_error(hr as u32)
        ))
    }
}

pub struct SpawnedProcess {
    pub process: OwnedHandle,
    pub thread: OwnedHandle,
    pub pid: u32,
}

pub struct RestrictedSpawnOptions<'a> {
    pub exe_path: &'a Path,
    pub cmdline: &'a str,
    pub cwd: Option<&'a Path>,
    /// Job that receives the process atomically (`PROC_THREAD_ATTRIBUTE_JOB_LIST`).
    pub job: Option<HANDLE>,
    pub stdio: Option<(HANDLE, HANDLE, HANDLE)>,
    /// Handles allowed to be inherited (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
    pub inherit_handles: &'a [HANDLE],
    pub pseudo_console: Option<HPCON>,
    pub env_block: Option<&'a [u16]>,
    pub extra_flags: u32,
    pub no_window: bool,
}

/// The explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`: the caller's list plus the std handles
/// (null and INVALID_HANDLE_VALUE skipped, no duplicates). Empty = nothing is inherited.
pub(crate) fn inherit_list(inherit: &[HANDLE], stdio: Option<(HANDLE, HANDLE, HANDLE)>) -> Vec<HANDLE> {
    let std = stdio.map_or_else(Vec::new, |(a, b, c)| vec![a, b, c]);
    let mut out: Vec<HANDLE> = Vec::new();
    for h in inherit.iter().copied().chain(std) {
        if !h.is_null() && h != INVALID_HANDLE_VALUE && !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

/// Spawn a suspended child with `CreateProcessAsUserW(restricted token)` inside the `CodeSbx.Cmd`
/// AppContainer (capability `internetClient`). The caller resumes the main thread.
/// `desktop` is `STARTUPINFOW.lpDesktop` (`station\desktop`); `None` inherits the parent's.
pub fn spawn_restricted_in_appcontainer(
    token: &OwnedHandle,
    ac_sid: &OwnedSid,
    desktop: Option<&str>,
    opts: &RestrictedSpawnOptions<'_>,
) -> Result<SpawnedProcess, String> {
    let inet = OwnedSid::well_known(WinCapabilityInternetClientSid)?;
    let mut cap_attrs = [SID_AND_ATTRIBUTES {
        Sid: inet.as_psid(),
        Attributes: SE_GROUP_ENABLED as u32,
    }];
    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac_sid.as_psid(),
        Capabilities: cap_attrs.as_mut_ptr(),
        CapabilityCount: 1,
        Reserved: 0,
    };

    // L3: whenever handles are inherited, only the ones in this explicit list are (never every
    // inheritable host handle)
    let mut handle_list_storage = inherit_list(opts.inherit_handles, opts.stdio);

    let mut attr_count = 1u32;
    if opts.job.is_some() {
        attr_count += 1;
    }
    if !handle_list_storage.is_empty() {
        attr_count += 1;
    }
    if opts.pseudo_console.is_some() {
        attr_count += 1;
    }

    let mut attrs = ProcThreadAttrList::allocate(attr_count)?;
    // SAFETY (all updates): each value's storage (sec_caps, job_handle_storage, handle_list_storage, the HPCON
    // value itself) outlives the attribute list, which is used only by the CreateProcessAsUserW call below
    unsafe {
        attrs.update(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const sec_caps).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
    }

    let job_handle_storage: [HANDLE; 1] = [opts.job.unwrap_or(null_mut())];
    if opts.job.is_some() {
        unsafe {
            attrs.update(
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                job_handle_storage.as_ptr().cast(),
                size_of::<HANDLE>(),
            )?;
        }
    }

    if !handle_list_storage.is_empty() {
        unsafe {
            attrs.update(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handle_list_storage.as_mut_ptr().cast(),
                handle_list_storage.len() * size_of::<HANDLE>(),
            )?;
        }
    }

    if let Some(hpc) = opts.pseudo_console {
        unsafe {
            attrs.update(
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as *const std::ffi::c_void,
                size_of::<HPCON>(),
            )?;
        }
    }

    let mut desktop_wide = desktop.map(to_wide);
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    if let Some(d) = desktop_wide.as_mut() {
        si.StartupInfo.lpDesktop = d.as_mut_ptr();
    }
    si.lpAttributeList = attrs.as_mut_ptr();

    if let Some((stdin_h, stdout_h, stderr_h)) = opts.stdio {
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_h;
        si.StartupInfo.hStdOutput = stdout_h;
        si.StartupInfo.hStdError = stderr_h;
    }
    // bInheritHandles is set only together with the HANDLE_LIST attribute above
    let b_inherit = i32::from(!handle_list_storage.is_empty());

    let exe_wide = to_wide(&opts.exe_path.to_string_lossy());
    let mut cmd_wide = to_wide(opts.cmdline);
    let cwd_clean = opts.cwd.map(crate::strip_verbatim_prefix);
    let cwd_wide = cwd_clean.as_ref().map(|p| to_wide(&p.to_string_lossy()));
    let cwd_ptr = cwd_wide.as_ref().map_or(null(), |w| w.as_ptr());

    let mut flags = EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT
        | CREATE_SUSPENDED
        | opts.extra_flags;
    if opts.no_window {
        flags |= CREATE_NO_WINDOW;
    }
    let env_ptr = opts
        .env_block
        .map_or(null(), |b| b.as_ptr().cast::<std::ffi::c_void>());

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw(),
            exe_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            b_inherit,
            flags,
            env_ptr,
            cwd_ptr,
            &raw const si.StartupInfo,
            &raw mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW(`{}`) failed: {}",
            opts.exe_path.display(),
            last_win32_error()
        ));
    }

    let process = OwnedHandle::from_raw(pi.hProcess)
        .ok_or_else(|| "CreateProcessAsUserW returned null hProcess".to_string())?;
    let thread = OwnedHandle::from_raw(pi.hThread)
        .ok_or_else(|| "CreateProcessAsUserW returned null hThread".to_string())?;

    Ok(SpawnedProcess {
        process,
        thread,
        pid: pi.dwProcessId,
    })
}

#[cfg(test)]
mod restricted_spawn_tests {
    use super::*;
    use crate::job::SandboxJob;
    use crate::token::{create_restricted_token, token_is_appcontainer};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{OpenProcessToken, TerminateProcess};

    #[test]
    fn std_handles_always_go_into_the_explicit_inherit_list() {
        let h = |v: usize| v as HANDLE;
        // std handles without a caller list: the list is built from them (no blanket inheritance)
        assert_eq!(inherit_list(&[], Some((h(4), h(8), h(8)))), vec![h(4), h(8)]);
        // both: union without duplicates, caller order first
        assert_eq!(inherit_list(&[h(8), h(12)], Some((h(4), h(8), h(12)))), vec![h(8), h(12), h(4)]);
        // null / INVALID_HANDLE_VALUE are never listed; nothing at all = no inheritance
        assert_eq!(inherit_list(&[], Some((null_mut(), INVALID_HANDLE_VALUE, h(16)))), vec![h(16)]);
        assert!(inherit_list(&[], None).is_empty());
        assert!(inherit_list(&[], Some((null_mut(), null_mut(), INVALID_HANDLE_VALUE))).is_empty());
    }

    #[test]
    fn restricted_spawn_child_token_is_appcontainer() {
        let _g = crate::profile_test_lock();
        let (ac, _) = ensure_appcontainer_profile().expect("profile");
        let token = create_restricted_token(&ac).expect("restricted token");
        let job = SandboxJob::create().expect("job");
        let cmd = std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let opts = RestrictedSpawnOptions {
            exe_path: &cmd,
            cmdline: "cmd.exe /c exit 0",
            cwd: Some(Path::new(r"C:\Windows\System32")),
            job: Some(job.handle()),
            stdio: None,
            inherit_handles: &[],
            pseudo_console: None,
            env_block: None,
            extra_flags: 0,
            no_window: true,
        };
        let child = spawn_restricted_in_appcontainer(&token, &ac, None, &opts).expect("spawn");

        let mut raw: HANDLE = null_mut();
        let ok = unsafe { OpenProcessToken(child.process.as_raw(), TOKEN_QUERY, &raw mut raw) };
        let tok = OwnedHandle::from_raw(raw).filter(|_| ok != 0);
        let verdict = tok.as_ref().map(token_is_appcontainer);
        // Child never resumed: it ran no code and loaded no user32.
        unsafe {
            TerminateProcess(child.process.as_raw(), 1);
        }
        let tok = tok.expect("OpenProcessToken on suspended child");
        drop(tok);
        assert_eq!(verdict, Some(Ok(true)));
    }
}
