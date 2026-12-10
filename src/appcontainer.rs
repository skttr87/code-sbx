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

/// The `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY` attribute (0x2000F).
const ALL_APPLICATION_PACKAGES_POLICY_ATTRIBUTE: usize = 0x0002_000F;
/// `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT`: the process token drops ALL APPLICATION PACKAGES
/// (Less Privileged AppContainer, LPAC).
const ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 1;

/// Named capabilities of the sandbox token besides `internetClient` (S37 variant A, measured). The set that
/// keeps PowerShell 5.1, node, git, python and the IDE working under LPAC. `lpacClipboard` is NOT in it: with
/// it (or without LPAC) a ConPTY focus-in report opens the host clipboard to every process on that console.
pub const LPAC_CAPABILITY_NAMES: [&str; 13] = [
    "registryRead",
    "lpacAppExperience",
    "lpacCryptoServices",
    "lpacIdentityServices",
    "lpacInstrumentation",
    "lpacPnPNotifications",
    "lpacSessionManagement",
    "lpacServicesManagement",
    "lpacEnterprisePolicyChangeNotifications",
    "lpacWebPlatform",
    "lpacMedia",
    "lpacPrinting",
    "lpacCom",
];

/// Number of capabilities in the sandbox token: `internetClient` plus [`LPAC_CAPABILITY_NAMES`].
pub const SANDBOX_CAPABILITY_COUNT: usize = 1 + LPAC_CAPABILITY_NAMES.len();

/// The one line logged per session for the token mode.
pub fn token_mode_line() -> String {
    format!("sandbox token: LPAC, {SANDBOX_CAPABILITY_COUNT} capabilities")
}

/// Host tests only: spawn without the LPAC opt-out (the BASE comparison of the clipboard leak).
#[cfg(test)]
static LPAC_DISABLED_FOR_TESTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Host tests only: `true` removes the LPAC opt-out from every spawn (and nothing else).
#[cfg(test)]
pub fn disable_lpac_for_tests(off: bool) {
    LPAC_DISABLED_FOR_TESTS.store(off, std::sync::atomic::Ordering::SeqCst);
}

/// Capability SID of a named capability via `DeriveCapabilitySidsFromName`; every allocation of the
/// call is freed (group SIDs, extra capability SIDs, both arrays), the returned SID is `LocalFree`d on drop.
fn derive_capability_sid(name: &str) -> Result<OwnedSid, String> {
    use windows_sys::Win32::Security::DeriveCapabilitySidsFromName;
    let w = to_wide(name);
    let (mut gs, mut cs): (*mut PSID, *mut PSID) = (null_mut(), null_mut());
    let (mut gn, mut cn) = (0u32, 0u32);
    let ok = unsafe { DeriveCapabilitySidsFromName(w.as_ptr(), &raw mut gs, &raw mut gn, &raw mut cs, &raw mut cn) };
    if ok == 0 {
        return Err(format!("DeriveCapabilitySidsFromName({name}) failed: {}", last_win32_error()));
    }
    // SAFETY: on success `gs`/`cs` point to arrays of `gn`/`cn` LocalAlloc'd SID pointers (the arrays are
    // LocalAlloc'd too); each is read once and freed exactly once (the first capability SID is handed on).
    unsafe {
        let mut first: PSID = null_mut();
        if !cs.is_null() {
            for i in 0..cn as usize {
                let p = *cs.add(i);
                if i == 0 {
                    first = p;
                } else if !p.is_null() {
                    LocalFree(p);
                }
            }
            LocalFree(cs.cast());
        }
        if !gs.is_null() {
            for i in 0..gn as usize {
                let p = *gs.add(i);
                if !p.is_null() {
                    LocalFree(p);
                }
            }
            LocalFree(gs.cast());
        }
        if first.is_null() {
            return Err(format!("DeriveCapabilitySidsFromName({name}) returned no capability SID"));
        }
        OwnedSid::from_local_free(first)
    }
}

/// The capability SIDs of the sandbox token (`internetClient` first), owned so they outlive the spawn call.
fn sandbox_capability_sids() -> Result<Vec<OwnedSid>, String> {
    let mut v = Vec::with_capacity(SANDBOX_CAPABILITY_COUNT);
    v.push(OwnedSid::well_known(WinCapabilityInternetClientSid)?);
    for n in LPAC_CAPABILITY_NAMES {
        v.push(derive_capability_sid(n)?);
    }
    Ok(v)
}
/// Spawn a suspended child with `CreateProcessAsUserW(restricted token)` inside the `CodeSbx.Cmd`
/// Less Privileged AppContainer (LPAC, capabilities `internetClient` + [`LPAC_CAPABILITY_NAMES`]). The caller resumes the main thread.
/// `desktop` is `STARTUPINFOW.lpDesktop` (`station\desktop`); `None` inherits the parent's.
pub fn spawn_restricted_in_appcontainer(
    token: &OwnedHandle,
    ac_sid: &OwnedSid,
    desktop: Option<&str>,
    opts: &RestrictedSpawnOptions<'_>,
) -> Result<SpawnedProcess, String> {
    let cap_sids = sandbox_capability_sids()?;
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = cap_sids
        .iter()
        .map(|s| SID_AND_ATTRIBUTES { Sid: s.as_psid(), Attributes: SE_GROUP_ENABLED as u32 })
        .collect();
    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac_sid.as_psid(),
        Capabilities: cap_attrs.as_mut_ptr(),
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    // L3: whenever handles are inherited, only the ones in this explicit list are (never every
    // inheritable host handle)
    let mut handle_list_storage = inherit_list(opts.inherit_handles, opts.stdio);

    #[cfg(test)]
    let lpac = !LPAC_DISABLED_FOR_TESTS.load(std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let lpac = true;
    let mut attr_count = 1u32;
    if lpac {
        attr_count += 1;
    }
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

    // Less Privileged AppContainer: opt out of ALL APPLICATION PACKAGES
    let lpac_opt_out: u32 = ALL_APPLICATION_PACKAGES_OPT_OUT;
    if lpac {
        unsafe { attrs.update(ALL_APPLICATION_PACKAGES_POLICY_ATTRIBUTE, (&raw const lpac_opt_out).cast(), 4)? };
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
    fn capability_list_is_exactly_s37_variant_a_and_never_the_clipboard() {
        assert_eq!(
            LPAC_CAPABILITY_NAMES,
            [
                "registryRead",
                "lpacAppExperience",
                "lpacCryptoServices",
                "lpacIdentityServices",
                "lpacInstrumentation",
                "lpacPnPNotifications",
                "lpacSessionManagement",
                "lpacServicesManagement",
                "lpacEnterprisePolicyChangeNotifications",
                "lpacWebPlatform",
                "lpacMedia",
                "lpacPrinting",
                "lpacCom",
            ]
        );
        assert_eq!(SANDBOX_CAPABILITY_COUNT, 14);
        assert!(LPAC_CAPABILITY_NAMES.iter().all(|n| !n.to_ascii_lowercase().contains("clipboard")));
        assert_eq!(token_mode_line(), "sandbox token: LPAC, 14 capabilities");
        assert_eq!(ALL_APPLICATION_PACKAGES_POLICY_ATTRIBUTE, 0x2000F);
        assert_eq!(ALL_APPLICATION_PACKAGES_OPT_OUT, 1);
    }

    #[test]
    fn capability_sids_derive_distinct_and_free_cleanly() {
        let sids = sandbox_capability_sids().expect("sids");
        assert_eq!(sids.len(), SANDBOX_CAPABILITY_COUNT);
        let strs: Vec<String> = sids.iter().map(|s| s.to_string_sid().expect("string sid")).collect();
        let mut sorted = strs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), strs.len(), "{strs:?}");
        assert_eq!(strs[0], "S-1-15-3-1", "internetClient first");
        assert!(strs[1..].iter().all(|s| s.starts_with("S-1-15-3-")), "{strs:?}");
        // a clipboard capability would be a different SID: it must not be among them
        let clip = derive_capability_sid("lpacClipboard").expect("clip sid").to_string_sid().unwrap();
        assert!(!strs.contains(&clip));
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
