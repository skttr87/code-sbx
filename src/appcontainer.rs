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

thread_local! {
    static SHIELD_USER_SID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Process and thread descriptor of a shielded spawn: only the host user and SYSTEM, no ACE for the AppContainer
/// (S39: sandbox processes then cannot open, terminate or inject into it; the host keeps the creation handle).
pub(crate) fn shield_sddl(user_sid: &str) -> String {
    format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)")
}

/// While the guard lives, every sandbox spawn made by THIS thread gets the descriptor of [`shield_sddl`]. Used only
/// for the network proxy, so a hostile process in the same AppContainer cannot kill it and take over its port.
pub(crate) struct ShieldGuard;

pub(crate) fn shield_spawns_from_sandbox(user_sid: &str) -> ShieldGuard {
    SHIELD_USER_SID.with(|s| *s.borrow_mut() = Some(user_sid.to_string()));
    ShieldGuard
}

impl Drop for ShieldGuard {
    fn drop(&mut self) {
        SHIELD_USER_SID.with(|s| *s.borrow_mut() = None);
    }
}

/// A security descriptor made from SDDL, freed with `LocalFree`.
struct SdLocal(*mut std::ffi::c_void);

impl SdLocal {
    fn from_sddl(s: &str) -> Result<SdLocal, String> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        let w = to_wide(s);
        let mut sd: *mut std::ffi::c_void = null_mut();
        // SAFETY: valid NUL-terminated wide string; `sd` receives a LocalAlloc block owned by the returned value
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &raw mut sd, null_mut()) };
        if ok == 0 {
            return Err(format!("process SDDL `{s}`: {}", last_win32_error()));
        }
        Ok(SdLocal(sd))
    }
}

impl Drop for SdLocal {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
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
    if crate::netmode::current() == crate::netmode::NetMode::Proxy {
        return format!("sandbox token: LPAC, {SANDBOX_CAPABILITY_COUNT} capabilities (privateNetworkClientServer, no internetClient)");
    }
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

/// Host tests only (S38): spawn without the `internetClient` capability.
#[cfg(test)]
static NO_INTERNET_FOR_TESTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Host tests only (S38): `true` drops `internetClient` from every spawn.
#[cfg(test)]
pub fn no_internet_for_tests(off: bool) {
    NO_INTERNET_FOR_TESTS.store(off, std::sync::atomic::Ordering::SeqCst);
}

/// Host tests only (S39): extra capabilities appended to every spawn. `wk:InternetClientServer`,
/// `wk:PrivateNetworkClientServer` (well-known SIDs), `sid:S-1-15-3-...` or a plain capability name.
#[cfg(test)]
static EXTRA_CAPS_FOR_TESTS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub fn extra_caps_for_tests(v: &[&str]) {
    *EXTRA_CAPS_FOR_TESTS.lock().unwrap() = v.iter().map(|s| (*s).to_string()).collect();
}

/// Host tests only (S39): SDDL applied as the process AND thread security descriptor of every spawn.
#[cfg(test)]
static PROCESS_SDDL_FOR_TESTS: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub fn process_sddl_for_tests(s: Option<&str>) {
    *PROCESS_SDDL_FOR_TESTS.lock().unwrap() = s.map(str::to_string);
}

/// Host tests only (R1): process mitigation policy flags (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`, first
/// DWORD64) for every spawn; 0 = none.
#[cfg(test)]
static MITIGATION_FOR_TESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
pub fn mitigation_for_tests(flags: u64) {
    MITIGATION_FOR_TESTS.store(flags, std::sync::atomic::Ordering::SeqCst);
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
    // M012 Step 1A: the network mode of the session picks the network capability (see `netmode`): Product =
    // internetClient; Proxy = privateNetworkClientServer only (loopback works, no direct way out on Public)
    let proxy_mode = crate::netmode::current() == crate::netmode::NetMode::Proxy;
    #[cfg(test)]
    let internet = !proxy_mode && !NO_INTERNET_FOR_TESTS.load(std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let internet = !proxy_mode;
    if internet {
        v.push(OwnedSid::well_known(WinCapabilityInternetClientSid)?);
    }
    if proxy_mode {
        v.push(OwnedSid::well_known(windows_sys::Win32::Security::WinCapabilityPrivateNetworkClientServerSid)?);
    }
    for n in LPAC_CAPABILITY_NAMES {
        v.push(derive_capability_sid(n)?);
    }
    #[cfg(test)]
    for x in EXTRA_CAPS_FOR_TESTS.lock().unwrap().iter() {
        v.push(if x == "wk:InternetClientServer" {
            OwnedSid::well_known(windows_sys::Win32::Security::WinCapabilityInternetClientServerSid)?
        } else if x == "wk:PrivateNetworkClientServer" {
            OwnedSid::well_known(windows_sys::Win32::Security::WinCapabilityPrivateNetworkClientServerSid)?
        } else if let Some(s) = x.strip_prefix("sid:") {
            sid_from_string(s)?
        } else {
            derive_capability_sid(x)?
        });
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
    #[cfg(test)]
    let mitigation: [u64; 1] = [MITIGATION_FOR_TESTS.load(std::sync::atomic::Ordering::SeqCst)];
    #[cfg(test)]
    if mitigation[0] != 0 {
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

    #[cfg(test)]
    if mitigation[0] != 0 {
        // 0x20007 = PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY
        unsafe { attrs.update(0x0002_0007, mitigation.as_ptr().cast(), 8)? };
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
    // process AND thread security descriptor: the shield of the proxy spawn (see `shield_spawns_from_sandbox`), or
    // in test builds the S39 test override
    let shield_sddl: Option<String> = SHIELD_USER_SID.with(|s| s.borrow().as_ref().map(|u| shield_sddl(u)));
    #[cfg(test)]
    let shield_sddl = shield_sddl.or_else(|| PROCESS_SDDL_FOR_TESTS.lock().unwrap().clone());
    let sd_holder: Option<SdLocal> = match shield_sddl {
        Some(s) => Some(SdLocal::from_sddl(&s)?),
        None => None,
    };
    let sd_sa = sd_holder.as_ref().map(|h| windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: h.0,
        bInheritHandle: 0,
    });
    let sa_ptr = sd_sa.as_ref().map_or(null(), |s| std::ptr::from_ref(s));
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw(),
            exe_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            sa_ptr,
            sa_ptr,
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

    /// S38 measurement, no network assertions: runs `spikes\s38\prober` (std only) under the product token (LPAC +
    /// 14 capabilities), a non-LPAC AppContainer with internetClient, and LPAC without internetClient. Needs
    /// S38_GW and S38_UNASSIGNED. No session, no desktop, no job (the prober is a console exe that writes a file).
    /// The AC SID gets modify rights on one folder under `.tmp` only (removed again).
    #[test]
    #[ignore = "host: S38 network measurement"]
    fn host_s38_lan_probe_variants() {
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, ResumeThread, WaitForSingleObject};
        let _g = crate::profile_test_lock();
        let (ac, _) = ensure_appcontainer_profile().expect("profile");
        let sid = ac.to_string_sid().unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let exe_src = root.join("spikes").join("s38").join("prober").join("target").join("release").join("s38-prober.exe");
        let run = root.join(".tmp").join("s38-run");
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let exe = run.join("s38-prober.exe");
        std::fs::copy(&exe_src, &exe).unwrap();
        let ic = |args: &[&str]| {
            let o = std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output().unwrap();
            assert!(o.status.success(), "icacls {args:?}: {}", String::from_utf8_lossy(&o.stdout));
        };
        let dir = run.to_string_lossy().to_string();
        ic(&[&dir, "/grant", &format!("*{sid}:(OI)(CI)M")]);
        // LPAC tokens: the "ALL RESTRICTED APPLICATION PACKAGES" group is not needed because the AC SID itself is granted
        let gw = std::env::var("S38_GW").expect("S38_GW");
        let un = std::env::var("S38_UNASSIGNED").expect("S38_UNASSIGNED");
        for (label, no_lpac, no_inet) in [("A-LPAC+inet(product)", false, false), ("B-AC+inet(no LPAC)", true, false), ("C-LPAC-noinet", false, true), ("E-AC-noinet(no LPAC)", true, true)] {
            disable_lpac_for_tests(no_lpac);
            no_internet_for_tests(no_inet);
            let token = create_restricted_token(&ac).expect("restricted token");
            let out = run.join(format!("out-{}.txt", &label[..1]));
            let cmdline = format!("\"{}\" {} {} {} \"{}\" {}", exe.display(), label.replace(' ', "_"), gw, un, out.display(), std::env::var("S38_EXTRA").unwrap_or_default().replace(',', " "));
            let opts = RestrictedSpawnOptions {
                exe_path: &exe,
                cmdline: &cmdline,
                cwd: Some(&run),
                job: None,
                stdio: None,
                inherit_handles: &[],
                pseudo_console: None,
                env_block: None,
                extra_flags: 0,
                no_window: true,
            };
            let spawned = spawn_restricted_in_appcontainer(&token, &ac, None, &opts);
            disable_lpac_for_tests(false);
            no_internet_for_tests(false);
            let child = match spawned {
                Ok(c) => c,
                Err(e) => {
                    println!("---- {label} SPAWN FAILED: {e}");
                    continue;
                }
            };
            unsafe { ResumeThread(child.thread.as_raw()) };
            let waited = unsafe { WaitForSingleObject(child.process.as_raw(), 40_000) };
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(child.process.as_raw(), &raw mut code) };
            if waited != 0 {
                unsafe { TerminateProcess(child.process.as_raw(), 9) };
            }
            println!("---- {label} wait={waited} exit={code:#x}\n{}", std::fs::read_to_string(&out).unwrap_or_else(|e| format!("(no output: {e})")).trim());
        }
        ic(&[&dir, "/remove", &format!("*{sid}")]);
        let _ = std::fs::remove_dir_all(&run);
    }

    /// S39 measurement, no assertions: same-sandbox loopback WITHOUT internetClient (matrix per capability variant),
    /// then the OpenProcess/OpenThread matrix against a non-LPAC AppContainer process (default and hardened
    /// process/thread security descriptors). Needs S39_GW (LAN gateway). Uses `spikes\s39\prober` (std only).
    #[test]
    #[ignore = "host: S39 loopback and OpenProcess measurement"]
    fn host_s39_loopback_matrix() {
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, GetThreadId, ResumeThread, WaitForSingleObject};
        let _g = crate::profile_test_lock();
        let (ac, _) = ensure_appcontainer_profile().expect("profile");
        let sid = ac.to_string_sid().unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let exe_src = root.join("spikes").join("s39").join("prober").join("target").join("release").join("s39-prober.exe");
        let run = root.join(".tmp").join("s39-run");
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        let exe = run.join("s39-prober.exe");
        std::fs::copy(&exe_src, &exe).unwrap();
        let ic = |args: &[&str]| {
            let o = std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output().unwrap();
            assert!(o.status.success(), "icacls {args:?}: {}", String::from_utf8_lossy(&o.stdout));
        };
        let dir = run.to_string_lossy().to_string();
        ic(&[&dir, "/grant", &format!("*{sid}:(OI)(CI)M")]);
        let gw = std::env::var("S39_GW").expect("S39_GW");
        // user SID string (only the SID is used, never printed)
        let who = std::process::Command::new(r"C:\Windows\System32\whoami.exe").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
        let who = String::from_utf8_lossy(&who.stdout).to_string();
        let user_sid = who.trim().rsplit(',').next().unwrap().trim_matches('"').to_string();
        assert!(user_sid.starts_with("S-1-5-21-"), "user sid parse");

        let spawn = |no_lpac: bool, no_inet: bool, extra: &[&str], sddl: Option<&str>, args: &str| -> SpawnedProcess {
            disable_lpac_for_tests(no_lpac);
            no_internet_for_tests(no_inet);
            extra_caps_for_tests(extra);
            process_sddl_for_tests(sddl);
            let token = create_restricted_token(&ac).expect("restricted token");
            let cmdline = format!("\"{}\" {}", exe.display(), args);
            let opts = RestrictedSpawnOptions {
                exe_path: &exe,
                cmdline: &cmdline,
                cwd: Some(&run),
                job: None,
                stdio: None,
                inherit_handles: &[],
                pseudo_console: None,
                env_block: None,
                extra_flags: 0,
                no_window: true,
            };
            let r = spawn_restricted_in_appcontainer(&token, &ac, None, &opts);
            disable_lpac_for_tests(false);
            no_internet_for_tests(false);
            extra_caps_for_tests(&[]);
            process_sddl_for_tests(None);
            let c = r.expect("spawn");
            unsafe { ResumeThread(c.thread.as_raw()) };
            c
        };
        let wait_exit = |c: &SpawnedProcess, ms: u32| -> u32 {
            let w = unsafe { WaitForSingleObject(c.process.as_raw(), ms) };
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(c.process.as_raw(), &raw mut code) };
            if w != 0 {
                unsafe { TerminateProcess(c.process.as_raw(), 9) };
                return 0xDEAD;
            }
            code
        };
        let wait_file = |p: &Path, ms: u64| -> String {
            let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
            while std::time::Instant::now() < end {
                if let Ok(s) = std::fs::read_to_string(p) {
                    return s;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            "(no file)".to_string()
        };
        let port_of = |s: &str, k: &str| -> u16 {
            s.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
        };

        // (label, no_lpac, extra caps); every variant has no internetClient
        let variants: Vec<(&str, bool, Vec<&str>)> = vec![
            ("1 LPAC base, no inet", false, vec![]),
            ("2 LPAC+privateNetworkClientServer", false, vec!["wk:PrivateNetworkClientServer"]),
            ("3 LPAC+internetClientServer", false, vec!["wk:InternetClientServer"]),
            ("4a LPAC+lpacPackageManagerOperation", false, vec!["lpacPackageManagerOperation"]),
            ("4b LPAC+lpacPayments", false, vec!["lpacPayments"]),
            ("4c LPAC+lpacIme", false, vec!["lpacIme"]),
            ("4d LPAC+lpacDeviceAccess", false, vec!["lpacDeviceAccess"]),
            ("4e LPAC+enterpriseAuthentication", false, vec!["enterpriseAuthentication"]),
            ("5 non-LPAC AC, no inet", true, vec![]),
        ];
        // S39_ONLY="1,2,3,5": variant label prefixes to run (default all); S39_EXTRA="ip:port,..." extra TCP probes;
        // S39_SKIP_OPEN=1 skips the OpenProcess part
        let only: Vec<String> = std::env::var("S39_ONLY").map(|s| s.split(',').map(|x| x.trim().to_string()).collect()).unwrap_or_default();
        let extra_targets = std::env::var("S39_EXTRA").unwrap_or_default().replace(',', " ");
        for (i, (label, no_lpac, extra)) in variants.iter().enumerate() {
            if !only.is_empty() && !only.iter().any(|o| label.split(' ').next() == Some(o.as_str())) {
                continue;
            }
            let host_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            host_l.set_nonblocking(true).unwrap();
            let host_port = host_l.local_addr().unwrap().port();
            let (out_l, ports) = (run.join(format!("l{i}.txt")), run.join(format!("p{i}.txt")));
            let listener = spawn(
                *no_lpac,
                true,
                extra,
                None,
                &format!("listen \"{}\" \"{}\" 8 {gw} {host_port} {extra_targets}", out_l.display(), ports.display()),
            );
            let pf = wait_file(&ports, 8_000);
            let (p4, p6) = (port_of(&pf, "v4"), port_of(&pf, "v6"));
            println!("---- VARIANT {label}  (listener ports v4={p4} v6={p6}; 0 = bind failed)");
            if p4 != 0 || p6 != 0 {
                let o2 = run.join(format!("c2-{i}.txt"));
                let c2 = spawn(*no_lpac, true, extra, None, &format!("connect \"{}\" {p4} {p6}", o2.display()));
                wait_exit(&c2, 15_000);
                println!("(b) second process, same variant:\n{}", wait_file(&o2, 1000).trim());
                if i != 0 {
                    let o1 = run.join(format!("c1-{i}.txt"));
                    let c1 = spawn(false, true, &[], None, &format!("connect \"{}\" {p4} {p6}", o1.display()));
                    wait_exit(&c1, 15_000);
                    println!("(c) LPAC product caps minus internetClient (variant 1):\n{}", wait_file(&o1, 1000).trim());
                }
                let mut h = String::new();
                for (n, p) in [("v4", p4), ("v6", p6)] {
                    if p == 0 {
                        continue;
                    }
                    let addr: std::net::SocketAddr = if n == "v4" { ([127, 0, 0, 1], p).into() } else { (std::net::Ipv6Addr::LOCALHOST, p).into() };
                    let r = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(3000));
                    h.push_str(&format!("e host -> listener {n}: {}\n", r.map_or_else(|e| format!("ERR {}", e.raw_os_error().unwrap_or(-1)), |_| "CONNECTED".to_string())));
                }
                println!("{}", h.trim());
            }
            let code = wait_exit(&listener, 120_000);
            println!("listener exit={code:#x}\n{}", wait_file(&out_l, 500).trim());
            let mut host_acc = 0;
            while host_l.accept().is_ok() {
                host_acc += 1;
            }
            println!("e connections that reached the host loopback listener from the sandbox listener: {host_acc}");
        }

        // OpenProcess / OpenThread against a non-LPAC AppContainer process, from an LPAC attacker and a non-LPAC attacker
        let ac_s = &sid;
        let sds: Vec<(&str, Option<String>)> = vec![
            ("default (no descriptor passed)", None),
            ("explicit deny AC SID: D:(D;;GA;;;AC)(A;;GA;;;user)(A;;GA;;;SY)", Some(format!("D:(D;;GA;;;{ac_s})(A;;GA;;;{user_sid})(A;;GA;;;SY)"))),
            ("no AC ACE: D:(A;;GA;;;user)(A;;GA;;;SY)", Some(format!("D:(A;;GA;;;{user_sid})(A;;GA;;;SY)"))),
        ];
        for (j, (sl, sddl)) in sds.iter().enumerate() {
            if std::env::var("S39_SKIP_OPEN").is_ok() {
                break;
            }
            let target = spawn(true, true, &[], sddl.as_deref(), "sleep 40");
            let (pid, tid) = (target.pid, unsafe { GetThreadId(target.thread.as_raw()) });
            for (k, (al, a_no_lpac)) in [("LPAC attacker", false), ("non-LPAC attacker", true)].into_iter().enumerate() {
                let o = run.join(format!("op-{j}-{k}.txt"));
                let att = spawn(a_no_lpac, true, &[], None, &format!("openproc \"{}\" {pid} {tid}", o.display()));
                wait_exit(&att, 15_000);
                println!("---- OPEN target=non-LPAC AC, descriptor: {sl}; {al}\n{}", wait_file(&o, 1000).trim());
            }
            unsafe { TerminateProcess(target.process.as_raw(), 1) };
        }
        ic(&[&dir, "/remove", &format!("*{sid}")]);
        let _ = std::fs::remove_dir_all(&run);
    }
}
