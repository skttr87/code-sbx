//! Window station, sandbox desktop and the H19 ACE (M008 Step 2; S23/S25 design).
//!
//! The sandbox AppContainer needs two things on the session's `Service-0x0-<luid>$` station:
//! one distinct allow ACE `(A;;0x20002;;;<UserSID>)` (H19) and its own desktop `code-sbx-<hex>`.
//! Before the ACE is added, the station's full SDDL and raw DACL bytes are saved in memory and in
//! per-station crash files (`data\host-state\h19-<station>.sddl` / `.dacl.bin`). Teardown (on drop,
//! error path; a panic aborts, the next launch or `cleanup-host` repairs) closes the desktop, removes the ACE only when no `code-sbx-*` desktop remains, verifies
//! the station is byte-identical to the snapshot and only then deletes the crash files.
//! Only this station's DACL is ever written; WinSta0 is never touched.
//! Windows itself never creates that station (Chromium based apps do). At launch, when it is missing,
//! code-sbx creates it the same way (H28): the access list of WinSta0 is copied, never the token's
//! default list.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{BOOL, CloseHandle, GetLastError, HANDLE, LPARAM, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, AddAccessAllowedAceEx, AddAce, EqualSid, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetUserObjectSecurity, InitializeAcl,
    InitializeSecurityDescriptor, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    GetTokenInformation, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetUserObjectSecurity,
    TOKEN_QUERY, TokenDefaultDacl,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, EnumDesktopsW,
    EnumWindowStationsW, GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, HDESK, HWINSTA,
    OpenDesktopW, OpenWindowStationW, SetProcessWindowStation, SetThreadDesktop,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentThreadId, ReleaseMutex, WaitForSingleObject,
};

use crate::appcontainer::{OwnedSid, sid_from_string};
use crate::host::{append_host_change, host_changes_log_path};
use crate::token::{open_own_token, token_auth_luid, token_user_sid};
use crate::to_wide;

/// READ_CONTROL | WINSTA_READATTRIBUTES
pub const ACE_MASK: u32 = 0x0002_0002;
/// DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_WRITEOBJECTS
pub const APPCONTAINER_DESKTOP_MASK: u32 = 0x83;
pub const DESKTOP_PREFIX: &str = "code-sbx-";

/// READ_CONTROL | WRITE_DAC | ENUMDESKTOPS | READATTRIBUTES | CREATEDESKTOP | ENUMERATE
const STATION_ACCESS: u32 = 0x0006_010B;
/// How long a launch waits for a missing session station.
const STATION_WAIT: Duration = Duration::from_secs(5);
const WRITE_DAC: u32 = 0x0004_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const DACL_INFO: u32 = 0x4;
/// OWNER | GROUP | DACL | LABEL
const FULL_INFO: u32 = 0x1 | 0x2 | 0x4 | 0x10;
/// SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED
const CONTROL_BITS: u16 = 0x0100 | 0x0400 | 0x1000;

/// Every switch of the process window station is serialised here.
static SWITCH: Mutex<()> = Mutex::new(());

/// Name Windows gives the unnamed station of a logon session: `Service-0x<high>-<low>$`.
pub fn station_name_for_luid(high: i32, low: u32) -> String {
    format!("Service-0x{high:x}-{low:x}$")
}

fn clean_station(station: &str) -> String {
    station
        .chars()
        .filter(|c| *c != '$')
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect()
}

/// `(sddl file, dacl bytes file)` for one station, inside `host_state_dir`.
pub fn crash_paths(host_state_dir: &Path, station: &str) -> (PathBuf, PathBuf) {
    let base = format!("h19-{}", clean_station(station));
    (
        host_state_dir.join(format!("{base}.sddl")),
        host_state_dir.join(format!("{base}.dacl.bin")),
    )
}

pub fn host_state_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("data").join("host-state")
}

/// The full descriptor text and raw DACL bytes of a station.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub sddl: String,
    pub dacl: Vec<u8>,
}

impl Snapshot {
    pub fn read(station: HWINSTA) -> Result<Self, String> {
        Ok(Self { sddl: full_sddl(station)?, dacl: dacl_bytes(station)? })
    }

    /// FNV-1a 64 of the SDDL text, for reports (never the text itself).
    pub fn sddl_hash(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.sddl.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{h:016x}")
    }
}

/// Err names what differs (SDDL text and/or DACL bytes).
pub fn compare_snapshots(expected: &Snapshot, actual: &Snapshot) -> Result<(), String> {
    let mut diffs = Vec::new();
    if expected.sddl != actual.sddl {
        diffs.push("SDDL text differs".to_string());
    }
    if expected.dacl != actual.dacl {
        let at = expected
            .dacl
            .iter()
            .zip(&actual.dacl)
            .position(|(a, b)| a != b)
            .map_or_else(|| "length".to_string(), |i| format!("byte {i}"));
        diffs.push(format!(
            "DACL bytes differ ({} vs {} bytes, first difference at {at})",
            expected.dacl.len(),
            actual.dacl.len()
        ));
    }
    if diffs.is_empty() { Ok(()) } else { Err(diffs.join("; ")) }
}

fn err() -> u32 {
    unsafe { GetLastError() }
}

unsafe fn from_wide_ptr(p: *const u16) -> String {
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

unsafe extern "system" fn on_name(name: windows_sys::core::PCWSTR, lp: LPARAM) -> BOOL {
    unsafe { (*(lp as *mut Vec<String>)).push(from_wide_ptr(name)) };
    1
}

fn raw_sd(h: HANDLE, info: u32) -> Result<Vec<u64>, String> {
    let mut need = 0u32;
    unsafe { GetUserObjectSecurity(h, &info, null_mut(), 0, &mut need) };
    if need == 0 {
        return Err(format!("GetUserObjectSecurity size query error {}", err()));
    }
    let mut sd = vec![0u64; (need as usize).div_ceil(8) + 1];
    if unsafe { GetUserObjectSecurity(h, &info, sd.as_mut_ptr().cast(), need, &mut need) } == 0 {
        return Err(format!("GetUserObjectSecurity error {}", err()));
    }
    Ok(sd)
}

/// Owner, group, DACL and label as SDDL text.
pub fn full_sddl(h: HANDLE) -> Result<String, String> {
    let mut sd = raw_sd(h, FULL_INFO)?;
    let mut s: *mut u16 = null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            FULL_INFO,
            &mut s,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("SD to SDDL error {}", err()));
    }
    let out = unsafe { from_wide_ptr(s) };
    unsafe { LocalFree(s.cast()) };
    Ok(out)
}

struct Dacl {
    _sd: Vec<u64>,
    acl: *mut ACL,
    control: u16,
    defaulted: i32,
}

fn read_dacl(h: HANDLE) -> Result<Dacl, String> {
    let mut sd = raw_sd(h, DACL_INFO)?;
    let (mut control, mut rev) = (0u16, 0u32);
    let (mut present, mut defaulted) = (0, 0);
    let mut acl: *mut ACL = null_mut();
    let p = sd.as_mut_ptr().cast();
    if unsafe { GetSecurityDescriptorControl(p, &mut control, &mut rev) } == 0 {
        return Err(format!("GetSecurityDescriptorControl error {}", err()));
    }
    let got = unsafe { GetSecurityDescriptorDacl(p, &mut present, &mut acl, &mut defaulted) };
    if got == 0 || present == 0 || acl.is_null() {
        return Err("the station has no DACL to edit".into());
    }
    Ok(Dacl { _sd: sd, acl, control, defaulted })
}

/// The raw bytes of the DACL (AclSize bytes).
pub fn dacl_bytes(h: HANDLE) -> Result<Vec<u8>, String> {
    let d = read_dacl(h)?;
    let size = unsafe { (*d.acl).AclSize } as usize;
    Ok(unsafe { std::slice::from_raw_parts(d.acl.cast::<u8>(), size) }.to_vec())
}

/// Exactly our ACE: ACCESS_ALLOWED, AceFlags 0, mask 0x20002, the user SID.
unsafe fn is_ours(ace: *const u8, user: &OwnedSid) -> bool {
    unsafe {
        let h = &*ace.cast::<ACE_HEADER>();
        h.AceType == 0
            && h.AceFlags == 0
            && *ace.add(4).cast::<u32>() == ACE_MASK
            && EqualSid(ace.add(8) as _, user.as_psid()) != 0
    }
}

fn aces(d: &Dacl) -> Result<Vec<(*const u8, u16)>, String> {
    let count = unsafe { (*d.acl).AceCount };
    (0..u32::from(count))
        .map(|i| {
            let mut p: *mut c_void = null_mut();
            if unsafe { GetAce(d.acl, i, &mut p) } == 0 {
                return Err(format!("GetAce({i}) error {}", err()));
            }
            Ok((p as *const u8, unsafe { (*p.cast::<ACE_HEADER>()).AceSize }))
        })
        .collect()
}

fn user_sid() -> Result<OwnedSid, String> {
    let tok = open_own_token(TOKEN_QUERY)?;
    sid_from_string(&token_user_sid(tok.as_raw())?)
}

/// How many copies of our exact ACE the station's DACL holds.
pub fn count_ours(h: HANDLE) -> Result<usize, String> {
    let d = read_dacl(h)?;
    let user = user_sid()?;
    Ok(aces(&d)?.iter().filter(|a| unsafe { is_ours(a.0, &user) }).count())
}

/// `add`: append our ACE with AddAccessAllowedAceEx (AceFlags 0). Otherwise copy every ACE except
/// our exact one. All other ACEs are copied byte for byte, in order.
fn rewrite(h: HANDLE, add: bool) -> Result<String, String> {
    let d = read_dacl(h)?;
    let user = user_sid()?;
    let list = aces(&d)?;
    let ours: Vec<usize> = list
        .iter()
        .enumerate()
        .filter(|(_, a)| unsafe { is_ours(a.0, &user) })
        .map(|x| x.0)
        .collect();
    if add && !ours.is_empty() {
        return Ok("already present, nothing written".into());
    }
    if !add && ours.is_empty() {
        return Ok("not present, nothing written".into());
    }
    if !add && ours.len() != 1 {
        return Err(format!("{} copies of our ACE found; refusing to edit", ours.len()));
    }
    let (rev, size) = unsafe { (u32::from((*d.acl).AclRevision), (*d.acl).AclSize as usize) };
    let new_size = if add {
        size + 8 + unsafe { GetLengthSid(user.as_psid()) } as usize
    } else {
        size - list[ours[0]].1 as usize
    };
    let mut buf = vec![0u32; new_size.div_ceil(4)];
    let new = buf.as_mut_ptr().cast::<ACL>();
    if unsafe { InitializeAcl(new, new_size as u32, rev) } == 0 {
        return Err(format!("InitializeAcl error {}", err()));
    }
    for (i, (ace, ace_size)) in list.iter().enumerate() {
        if !add && ours.contains(&i) {
            continue;
        }
        if unsafe { AddAce(new, rev, u32::MAX, (*ace).cast(), u32::from(*ace_size)) } == 0 {
            return Err(format!("AddAce({i}) error {}", err()));
        }
    }
    if add && unsafe { AddAccessAllowedAceEx(new, rev, 0, ACE_MASK, user.as_psid()) } == 0 {
        return Err(format!("AddAccessAllowedAceEx error {}", err()));
    }
    let mut abs: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let abs_p = (&raw mut abs).cast();
    let mut bits = d.control & CONTROL_BITS;
    if bits & 0x0400 != 0 {
        bits |= 0x0100;
    }
    let ok = unsafe {
        InitializeSecurityDescriptor(abs_p, 1) != 0
            && SetSecurityDescriptorDacl(abs_p, 1, new, d.defaulted) != 0
            && SetSecurityDescriptorControl(abs_p, CONTROL_BITS, bits) != 0
    };
    if !ok {
        return Err(format!("building the descriptor failed, error {}", err()));
    }
    let info = DACL_INFO;
    if unsafe { SetUserObjectSecurity(h, &info, abs_p) } == 0 {
        return Err(format!("SetUserObjectSecurity error {}", err()));
    }
    Ok(format!("written; DACL {size} -> {new_size} bytes, {} ACEs before", list.len()))
}

/// One host process at a time may add or remove the ACE and create or count desktops.
/// Taken only for the duration of one operation (never stored), so it is released by the
/// acquiring thread.
struct Lock(HANDLE);

impl Lock {
    fn take() -> Result<Self, String> {
        let name = to_wide(r"Local\code-sbx-h19-station");
        let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if h.is_null() {
            return Err(format!("CreateMutexW error {}", err()));
        }
        match unsafe { WaitForSingleObject(h, 30_000) } {
            0 | 0x80 => Ok(Self(h)),
            w => {
                unsafe { CloseHandle(h) };
                Err(format!("station mutex wait returned 0x{w:X}"))
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

/// An owned handle to the session's service station, opened with WRITE_DAC.
pub struct Station {
    handle: HWINSTA,
    pub name: String,
}

/// The enumerated name that is the wanted station (case-insensitive), if any.
fn find_station<'a>(names: &'a [String], wanted: &str) -> Option<&'a String> {
    names.iter().find(|n| n.eq_ignore_ascii_case(wanted))
}

/// WinSta0's access list must have at least this many entries before it may be copied (standard
/// Windows 11: 17).
const MIN_WINSTA0_ACES: usize = 10;

/// Why creating the station from WinSta0's access list is refused; `None` = fine to create.
fn winsta0_dacl_refusal(ace_count: usize, only_default_entries: bool) -> Option<String> {
    if ace_count < MIN_WINSTA0_ACES {
        return Some(format!(
            "WinSta0's access list has only {ace_count} entries (fewer than {MIN_WINSTA0_ACES}); the station is not created"
        ));
    }
    if only_default_entries {
        return Some("WinSta0's access list holds only default entries; the station is not created".into());
    }
    None
}

/// A created station is kept only when its name is the wanted one.
fn created_name_ok(created: &str, wanted: &str) -> bool {
    created.eq_ignore_ascii_case(wanted)
}

/// Teardown: our station operations failed and the wanted name is no longer listed, so Windows removed
/// the station and the ACE went with it. A name that is still listed is a real problem.
fn station_removed_by_windows(op_failed: bool, name_listed: bool) -> bool {
    op_failed && !name_listed
}

/// EnumDesktopsW returns FALSE with no error set for a station that has no desktop at all (S47);
/// that is an empty list, not a failure. Any other FALSE is a failure.
fn enum_desktops_failed(ret: BOOL, names_empty: bool, last_error: u32) -> bool {
    ret == 0 && !(names_empty && last_error == 0)
}

fn station_name_listed(wanted: &str) -> bool {
    let mut names: Vec<String> = Vec::new();
    if unsafe { EnumWindowStationsW(Some(on_name), (&raw mut names) as LPARAM) } == 0 {
        return true; // cannot tell: never hide a problem
    }
    find_station(&names, wanted).is_some()
}

fn object_name(h: HANDLE) -> Result<String, String> {
    let mut buf = [0u16; 256];
    let mut need = 0u32;
    if unsafe { GetUserObjectInformationW(h, 2, buf.as_mut_ptr().cast(), (buf.len() * 2) as u32, &raw mut need) } == 0 {
        return Err(format!("GetUserObjectInformationW(UOI_NAME) error {}", err()));
    }
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// H28: create the session station like Chromium based apps do: `CreateWindowStationW(NULL, ...)` with
/// WinSta0's access list (DACL only, read-only) as the security descriptor. Never NULL attributes and
/// never the token's default list. Refuses when that list looks unusual or the name is not `wanted`.
fn create_session_station(dist_root: &Path, wanted: &str) -> Result<Station, String> {
    let w0 = to_wide("WinSta0");
    let ws = unsafe { OpenWindowStationW(w0.as_ptr(), 0, READ_CONTROL) };
    if ws.is_null() {
        return Err(format!("OpenWindowStationW(WinSta0, READ_CONTROL) error {}", err()));
    }
    let d = read_dacl(ws);
    unsafe { CloseWindowStation(ws) };
    let d = d?;
    let count = usize::from(unsafe { (*d.acl).AceCount });
    let size = unsafe { (*d.acl).AclSize };
    let only_default = station_has_only_default_entries(&acl_keys(d.acl)?, &token_default_keys()?);
    if let Some(why) = winsta0_dacl_refusal(count, only_default) {
        return Err(why);
    }
    let mut abs: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let abs_p = (&raw mut abs).cast();
    if unsafe { InitializeSecurityDescriptor(abs_p, 1) } == 0
        || unsafe { SetSecurityDescriptorDacl(abs_p, 1, d.acl, 0) } == 0
    {
        return Err(format!("building the station descriptor failed, error {}", err()));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: abs_p,
        bInheritHandle: 0,
    };
    let h = unsafe { CreateWindowStationW(null(), 0, STATION_ACCESS, &sa) };
    if h.is_null() {
        return Err(format!("CreateWindowStationW error {}", err()));
    }
    let mut st = Station { handle: h, name: String::new() }; // closes the handle on every refusal below
    st.name = object_name(h)?;
    if !created_name_ok(&st.name, wanted) {
        return Err(format!("the created station is named {}, not {wanted}; closed again", st.name));
    }
    log(
        dist_root,
        "H28_STATION_CREATE",
        &st.name,
        &format!("created from WinSta0's access list ({size} B, {count} ACEs); closed with the session"),
    );
    Ok(st)
}

impl Station {
    pub fn handle(&self) -> HWINSTA {
        self.handle
    }

    fn wanted_name() -> Result<String, String> {
        let tok = open_own_token(TOKEN_QUERY)?;
        let (high, low) = token_auth_luid(tok.as_raw())?;
        Ok(station_name_for_luid(high, low))
    }

    /// Open the current session's `Service-0x<luid>$` station; `Ok(None)` when it does not exist
    /// (it lives only while some process holds a handle; Chromium based apps create it). Fails when
    /// WRITE_DAC is not granted; nothing is created or changed.
    pub fn try_open_session() -> Result<Option<Self>, String> {
        let wanted = Self::wanted_name()?;
        let mut names: Vec<String> = Vec::new();
        if unsafe { EnumWindowStationsW(Some(on_name), (&raw mut names) as LPARAM) } == 0 {
            return Err(format!("EnumWindowStationsW error {}", err()));
        }
        let Some(name) = find_station(&names, &wanted) else {
            return Ok(None);
        };
        let w = to_wide(name);
        let h = unsafe { OpenWindowStationW(w.as_ptr(), 0, STATION_ACCESS) };
        if h.is_null() {
            let e = err();
            let why = if e == 5 { " (access denied: WRITE_DAC is not granted)" } else { "" };
            return Err(format!(
                "OpenWindowStationW({name}, 0x{STATION_ACCESS:X}) error {e}{why}; no change made"
            ));
        }
        // the open succeeded with WRITE_DAC in the access mask
        const _: () = assert!(STATION_ACCESS & WRITE_DAC != 0);
        Ok(Some(Self { handle: h, name: name.clone() }))
    }

    /// Like [`Self::try_open_session`], but a missing station is an error (read-only checks never create it).
    pub fn open_session() -> Result<Self, String> {
        Self::try_open_session()?.ok_or_else(|| {
            let wanted = Self::wanted_name().unwrap_or_default();
            format!("window station {wanted} does not exist right now (Windows creates and removes it itself)")
        })
    }

    /// Launch path only (H28): open the session's station; when it is missing, create it the way
    /// Chromium based apps do, with WinSta0's access list copied (a station made with the token's
    /// default list breaks user32 start-up in the sandbox, 0xC0000142, so that is never used). If the
    /// creation is refused (unexpected WinSta0 list, wrong name), poll for `timeout` as a fallback and
    /// then refuse the launch. Read-only paths use [`Self::try_open_session`] and never create.
    pub fn open_or_create_session(dist_root: &Path, timeout: Duration) -> Result<Self, String> {
        let wanted = Self::wanted_name()?;
        if let Some(s) = Self::try_open_session()? {
            return Ok(s);
        }
        match create_session_station(dist_root, &wanted) {
            Ok(s) => Ok(s),
            Err(why) => {
                log(dist_root, "H28_STATION_REFUSED", &wanted, &why);
                wait_for_station(Self::try_open_session, timeout, Duration::from_millis(100), &wanted)
            }
        }
    }
    pub fn snapshot(&self) -> Result<Snapshot, String> {
        Snapshot::read(self.handle)
    }

    /// Names of all desktops in the station.
    pub fn desktop_names(&self) -> Result<Vec<String>, String> {
        let mut v: Vec<String> = Vec::new();
        unsafe { windows_sys::Win32::Foundation::SetLastError(0) };
        let ret = unsafe { EnumDesktopsW(self.handle, Some(on_name), (&raw mut v) as LPARAM) };
        let e = err();
        if enum_desktops_failed(ret, v.is_empty(), e) {
            return Err(format!("EnumDesktopsW({}) error {e}", self.name));
        }
        Ok(v)
    }

    /// Number of `code-sbx-*` desktops in the station.
    pub fn code_desktops(&self) -> Result<usize, String> {
        Ok(self
            .desktop_names()?
            .iter()
            .filter(|n| n.to_ascii_lowercase().starts_with(DESKTOP_PREFIX))
            .count())
    }

    pub fn count_ours(&self) -> Result<usize, String> {
        count_ours(self.handle)
    }
}

impl Drop for Station {
    fn drop(&mut self) {
        unsafe { CloseWindowStation(self.handle) };
    }
}

/// The refusal text for a session station that stays missing.
fn missing_station_message(wanted: &str) -> String {
    format!(
        "Windows' background window station for this sign-in ({wanted}) is missing right now. Wait a few minutes and start code-sbx again, or sign out of Windows and back in."
    )
}

/// Poll `open` until it yields a station or `timeout` has passed (one try always happens).
fn wait_for_station<T>(
    mut open: impl FnMut() -> Result<Option<T>, String>,
    timeout: Duration,
    step: Duration,
    wanted: &str,
) -> Result<T, String> {
    let until = Instant::now() + timeout;
    loop {
        if let Some(s) = open()? {
            return Ok(s);
        }
        if Instant::now() >= until {
            return Err(missing_station_message(wanted));
        }
        std::thread::sleep(step);
    }
}

/// An ACE reduced to what identifies it: type, mask and SID (flags and size are ignored).
fn ace_key(ace: &[u8]) -> Vec<u8> {
    let mut k = vec![ace[0]];
    k.extend_from_slice(&ace[4..]);
    k
}

/// True when every entry of the station's access list (our own H19 entry excluded) is an entry of the
/// token's default access list. Windows' own session station carries many more entries (system, the
/// administrators, restricted and application-package groups); a station made with a token's default
/// list carries only those.
fn station_has_only_default_entries(station: &[Vec<u8>], token_default: &[Vec<u8>]) -> bool {
    station.iter().all(|s| token_default.contains(s))
}

fn acl_keys(acl: *const ACL) -> Result<Vec<Vec<u8>>, String> {
    if acl.is_null() {
        return Ok(Vec::new());
    }
    let count = u32::from(unsafe { (*acl).AceCount });
    (0..count)
        .map(|i| {
            let mut p: *mut c_void = null_mut();
            if unsafe { GetAce(acl.cast_mut(), i, &mut p) } == 0 {
                return Err(format!("GetAce({i}) error {}", err()));
            }
            let size = usize::from(unsafe { (*p.cast::<ACE_HEADER>()).AceSize });
            Ok(ace_key(unsafe { std::slice::from_raw_parts(p.cast::<u8>(), size) }))
        })
        .collect()
}

/// The entries of this process token's default access list (`TokenDefaultDacl`), read only.
fn token_default_keys() -> Result<Vec<Vec<u8>>, String> {
    let tok = open_own_token(TOKEN_QUERY)?;
    let mut len = 0u32;
    unsafe { GetTokenInformation(tok.as_raw(), TokenDefaultDacl, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(format!("GetTokenInformation(TokenDefaultDacl) size query error {}", err()));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8) + 1];
    if unsafe { GetTokenInformation(tok.as_raw(), TokenDefaultDacl, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(format!("GetTokenInformation(TokenDefaultDacl) error {}", err()));
    }
    // TOKEN_DEFAULT_DACL is a single ACL pointer into the same buffer
    acl_keys(unsafe { *buf.as_ptr().cast::<*const ACL>() })
}

/// Refuse a station whose access list holds nothing beyond our token's default entries: it is not the
/// one Windows creates for the sign-in (no change has been made when this is called).
fn check_station_is_windows_own(station: &Station) -> Result<(), String> {
    let d = read_dacl(station.handle)?;
    let user = user_sid()?;
    let mut keys = Vec::new();
    for (p, size) in aces(&d)? {
        if unsafe { is_ours(p, &user) } {
            continue;
        }
        keys.push(ace_key(unsafe { std::slice::from_raw_parts(p, usize::from(size)) }));
    }
    if station_has_only_default_entries(&keys, &token_default_keys()?) {
        return Err(format!(
            "window station {} does not look like the one Windows creates for this sign-in (its access list holds only default entries). Wait a few minutes and start code-sbx again, or sign out of Windows and back in. Nothing was changed.",
            station.name
        ));
    }
    Ok(())
}

fn log(dist_root: &Path, kind: &str, station: &str, detail: &str) {
    let detail = detail.replace('|', "/").replace(['\r', '\n'], " ");
    if let Err(e) = append_host_change(&host_changes_log_path(dist_root), kind, station, &detail) {
        eprintln!("host-changes log: {e}");
    }
}

fn remove_files(paths: &(PathBuf, PathBuf)) {
    let _ = std::fs::remove_file(&paths.0);
    let _ = std::fs::remove_file(&paths.1);
}

/// Compare the station with the crash files. `Ok(None)` = no crash files.
fn verify_against_files(
    station: &Station,
    paths: &(PathBuf, PathBuf),
) -> Result<Option<Result<(), String>>, String> {
    if !paths.0.exists() || !paths.1.exists() {
        return Ok(None);
    }
    let saved = Snapshot {
        sddl: std::fs::read_to_string(&paths.0).map_err(|e| format!("read {}: {e}", paths.0.display()))?,
        dacl: std::fs::read(&paths.1).map_err(|e| format!("read {}: {e}", paths.1.display()))?,
    };
    Ok(Some(compare_snapshots(&saved, &station.snapshot()?)))
}

/// Start of the recovery text when the ACE is absent and the station differs from the crash file.
pub const STALE_RECREATED: &str = "ACE absent; the station was recreated since the crash file was written";

/// Recovery with the station lock held. Removes our ACE only when no `code-sbx-*` desktop remains.
fn recover_locked(dist_root: &Path, station: &Station) -> Result<String, String> {
    let paths = crash_paths(&host_state_dir(dist_root), &station.name);
    let ours = station.count_ours()?;
    if ours == 0 {
        if paths.0.exists() || paths.1.exists() {
            let note = match verify_against_files(station, &paths)? {
                Some(Ok(())) => "station equals the crash file",
                Some(Err(e)) => {
                    // our ACE is absent: the station was recreated since the crash file was written,
                    // so there is nothing of ours to undo and the old record is stale
                    remove_files(&paths);
                    let msg = format!("{STALE_RECREATED} ({e}); stale crash files removed");
                    log(dist_root, "H19_RECOVER", &station.name, &msg);
                    return Ok(msg);
                }
                None => "incomplete crash files",
            };
            remove_files(&paths);
            let msg = format!("ACE absent; stale crash files deleted ({note})");
            log(dist_root, "H19_RECOVER", &station.name, &msg);
            return Ok(msg);
        }
        return Ok("nothing to recover".into());
    }
    let n = station.code_desktops()?;
    if n > 0 {
        return Ok(format!("ACE kept: {n} code-sbx desktop(s) remain in the station"));
    }
    let w = rewrite(station.handle, false)?;
    let msg = match verify_against_files(station, &paths)? {
        Some(Ok(())) => {
            remove_files(&paths);
            format!("leftover ACE removed ({w}); verified byte-identical to the crash file; crash files deleted")
        }
        Some(Err(e)) => {
            let msg = format!("leftover ACE removed ({w}); VERIFY FAILED against the crash file: {e}");
            log(dist_root, "H19_RECOVER", &station.name, &msg);
            return Err(msg);
        }
        None => format!("leftover ACE removed ({w}); no crash file, not verified"),
    };
    log(dist_root, "H19_RECOVER", &station.name, &msg);
    Ok(msg)
}

/// Crash recovery for the current station: if our ACE is present and no `code-sbx-*` desktop
/// remains, remove it and verify against the crash file. Returns what it did.
pub fn recover(dist_root: &Path) -> Result<String, String> {
    let Some(station) = Station::try_open_session()? else {
        return Ok("nothing to recover (the session station does not exist right now)".into());
    };
    let _lock = Lock::take()?;
    recover_locked(dist_root, &station)
}

/// Holds the H19 ACE on one station. Dropping it (error path; a panic aborts, the next launch or `cleanup-host` repairs) runs the release.
pub struct AceGuard {
    station: Station,
    snapshot: Snapshot,
    dist_root: PathBuf,
    armed: bool,
}

impl AceGuard {
    pub fn station(&self) -> &Station {
        &self.station
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Check WRITE_DAC (by opening), recover a leftover ACE, save the snapshot and crash files,
    /// then add exactly one ACE.
    pub fn attach(dist_root: &Path) -> Result<Self, String> {
        let station = Station::open_or_create_session(dist_root, STATION_WAIT)?;
        let _lock = Lock::take()?;
        if station.count_ours()? > 0 {
            let r = recover_locked(dist_root, &station)?;
            log(dist_root, "H19_RECOVER_BEFORE_ATTACH", &station.name, &r);
            if station.count_ours()? > 0 {
                return Err(format!(
                    "our ACE is present while a code-sbx desktop exists (another running instance?): {r}"
                ));
            }
        }
        check_station_is_windows_own(&station)?;
        let snapshot = station.snapshot()?;
        let dir = host_state_dir(dist_root);
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let paths = crash_paths(&dir, &station.name);
        std::fs::write(&paths.0, &snapshot.sddl).map_err(|e| format!("write {}: {e}", paths.0.display()))?;
        std::fs::write(&paths.1, &snapshot.dacl).map_err(|e| format!("write {}: {e}", paths.1.display()))?;
        let w = match rewrite(station.handle, true) {
            Ok(w) => w,
            Err(e) => {
                remove_files(&paths);
                return Err(e);
            }
        };
        let guard = Self { station, snapshot, dist_root: dist_root.to_path_buf(), armed: true };
        let n = guard.station.count_ours()?;
        if n != 1 {
            return Err(format!("after adding, {n} copies of our ACE are present"));
        }
        log(
            dist_root,
            "H19_ACE_ADD",
            &guard.station.name,
            &format!("{w}; snapshot sddl hash {}", guard.snapshot.sddl_hash()),
        );
        Ok(guard)
    }

    /// Remove the ACE when no `code-sbx-*` desktop remains, verify against the snapshot, delete the
    /// crash files only after that check passes. After closing handles the desktops vanish a moment
    /// later, so this polls (up to 3 s) before deciding. The guard stays armed until the ACE is
    /// removed and verified gone, so `Drop` retries after a failure (also a failed lock wait).
    ///
    /// When our station operations fail and Windows has removed the station (its name is no longer
    /// listed for about a second), the ACE went with it: the crash files are deleted and this is Ok.
    pub fn release(&mut self) -> Result<String, String> {
        if !self.armed {
            return Ok("already released".into());
        }
        match self.release_inner() {
            Ok(m) => Ok(m),
            Err(e) => {
                if !self.station_gone() {
                    return Err(e);
                }
                let name = self.station.name.clone();
                remove_files(&crash_paths(&host_state_dir(&self.dist_root), &name));
                self.armed = false;
                let msg = "station was removed by Windows; the ACE went with it".to_string();
                log(&self.dist_root, "H19_GONE", &name, &format!("{msg} (first error: {e})"));
                Ok(msg)
            }
        }
    }

    /// The wanted name stays unlisted for ~1 s (checked every 100 ms); a listed name ends the wait.
    fn station_gone(&self) -> bool {
        for _ in 0..10 {
            if !station_removed_by_windows(true, station_name_listed(&self.station.name)) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        true
    }

    fn release_inner(&mut self) -> Result<String, String> {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while self.station.code_desktops()? > 0 && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _lock = Lock::take()?;
        let name = self.station.name.clone();
        let n = self.station.code_desktops()?;
        if n > 0 {
            let msg = format!("ACE kept: {n} code-sbx desktop(s) remain in the station");
            log(&self.dist_root, "H19_ACE_KEPT", &name, &msg);
            return Ok(msg);
        }
        let w = rewrite(self.station.handle, false)?;
        log(&self.dist_root, "H19_ACE_REMOVE", &name, &w);
        let left = self.station.count_ours()?;
        if left != 0 {
            return Err(format!("{left} copy/copies of our ACE remain after the removal"));
        }
        self.armed = false;
        let now = self.station.snapshot()?;
        match compare_snapshots(&self.snapshot, &now) {
            Ok(()) => {
                remove_files(&crash_paths(&host_state_dir(&self.dist_root), &name));
                let msg = format!(
                    "ACE removed; SDDL and DACL byte-identical to the snapshot (sddl hash {}); crash files deleted",
                    now.sddl_hash()
                );
                log(&self.dist_root, "H19_VERIFY", &name, &msg);
                Ok(msg)
            }
            Err(e) => {
                let msg = format!("VERIFY FAILED after removing the ACE: {e}; crash files kept");
                log(&self.dist_root, "H19_VERIFY", &name, &msg);
                Err(msg)
            }
        }
    }
    /// Simulate a crash: leave the ACE and crash files in place without any release.
    #[cfg(test)]
    pub(crate) fn abandon(mut self) {
        self.armed = false;
    }
}

impl Drop for AceGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(e) = self.release() {
                eprintln!("H19 release failed: {e}");
            }
        }
    }
}

/// Run `f` while the process window station is `station`; restore the previous station and the
/// thread's desktop afterwards (also when `f` fails).
fn switched<T>(station: HWINSTA, f: impl FnOnce() -> T) -> Result<T, String> {
    let _lock = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
    let original = unsafe { GetProcessWindowStation() };
    let thread_desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    if unsafe { SetProcessWindowStation(station) } == 0 {
        return Err(format!("SetProcessWindowStation(sandbox station) error {}", err()));
    }
    let r = f();
    let mut problems = Vec::new();
    if unsafe { SetProcessWindowStation(original) } == 0 {
        problems.push(format!("SetProcessWindowStation(restore) error {}", err()));
    }
    if unsafe { GetThreadDesktop(GetCurrentThreadId()) } != thread_desktop
        && unsafe { SetThreadDesktop(thread_desktop) } == 0
    {
        problems.push(format!("SetThreadDesktop(restore) error {}", err()));
    }
    if problems.is_empty() { Ok(r) } else { Err(problems.join("; ")) }
}

/// The sandbox desktop `code-sbx-<hex>` inside the H19-prepared station. Dropping it closes the
/// desktop first, then releases the ACE (error path; a panic aborts, the next launch or `cleanup-host` repairs).
pub struct SandboxDesktop {
    desktop: HDESK,
    pub station_name: String,
    pub desktop_name: String,
    guard: AceGuard,
}

impl SandboxDesktop {
    /// H19 attach, then create the desktop with a DACL for the user (full) and the sandbox
    /// AppContainer SID (exactly 0x83). No mandatory label (S25 design).
    pub fn create(dist_root: &Path, ac_sid: &OwnedSid) -> Result<Self, String> {
        let guard = AceGuard::attach(dist_root)?;
        let desktop_name = format!("{DESKTOP_PREFIX}{}", crate::ide_server::random_hex(6)?);
        let user = token_user_sid(open_own_token(TOKEN_QUERY)?.as_raw())?;
        let sddl = to_wide(&format!(
            "D:P(A;;0x000F01FF;;;{user})(A;;0x{APPCONTAINER_DESKTOP_MASK:X};;;{})",
            ac_sid.to_string_sid()?
        ));
        let mut sd: *mut c_void = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("desktop SDDL conversion error {}", err()));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name_w = to_wide(&desktop_name);
        let made = switched(guard.station.handle, || {
            let d = unsafe { CreateDesktopW(name_w.as_ptr(), null(), null(), 0, GENERIC_ALL, &sa) };
            if d.is_null() { Err(err()) } else { Ok(d) }
        });
        unsafe { LocalFree(sd) };
        let desktop = match made {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                return Err(format!("CreateDesktopW({desktop_name}) in {} error {e}", guard.station.name));
            }
            Err(e) => return Err(e),
        };
        log(dist_root, "H17_DESKTOP_CREATE", &guard.station.name, &desktop_name);
        Ok(Self { desktop, station_name: guard.station.name.clone(), desktop_name, guard })
    }

    /// The raw desktop handle (for `EnumDesktopWindows` by the hidden-window sweeper); valid until teardown.
    pub fn raw_handle(&self) -> usize {
        self.desktop as usize
    }

    /// `STARTUPINFOW.lpDesktop` value: `<station>\<desktop>`.
    pub fn lp_desktop(&self) -> String {
        format!("{}\\{}", self.station_name, self.desktop_name)
    }

    fn close_desktop(&mut self) {
        if !self.desktop.is_null() {
            if unsafe { CloseDesktop(self.desktop) } == 0 {
                eprintln!("CloseDesktop({}) error {}", self.desktop_name, err());
            }
            self.desktop = null_mut();
            log(&self.guard.dist_root, "H17_DESKTOP_CLOSE", &self.station_name, &self.desktop_name);
        }
    }

    /// Close the desktop, then release the ACE and verify the station against the snapshot.
    pub fn teardown(mut self) -> Result<String, String> {
        self.close_desktop();
        self.guard.release()
    }
}

impl Drop for SandboxDesktop {
    fn drop(&mut self) {
        // the guard field drops (and releases the ACE) after this
        self.close_desktop();
    }
}

const READ_CONTROL: u32 = 0x0002_0000;

/// Owner, group and DACL of a window station or desktop handle (opened with READ_CONTROL), in an
/// 8-byte aligned buffer suitable for `AccessCheck`.
pub fn security_descriptor(h: HANDLE) -> Result<Vec<u64>, String> {
    raw_sd(h, 0x1 | 0x2 | 0x4)
}

/// Security descriptors of `WinSta0` and `WinSta0\Default`, read only (READ_CONTROL). The process
/// station is switched to WinSta0 for the desktop open and restored afterwards.
pub fn winsta0_descriptors() -> Result<(Vec<u64>, Vec<u64>), String> {
    let name = to_wide("WinSta0");
    let ws = unsafe { OpenWindowStationW(name.as_ptr(), 0, READ_CONTROL) };
    if ws.is_null() {
        return Err(format!("OpenWindowStationW(WinSta0, READ_CONTROL) error {}", err()));
    }
    let station_sd = security_descriptor(ws);
    let desktop_sd = switched(ws, || -> Result<Vec<u64>, String> {
        let dn = to_wide("Default");
        let d = unsafe { OpenDesktopW(dn.as_ptr(), 0, 0, READ_CONTROL) };
        if d.is_null() {
            return Err(format!("OpenDesktopW(WinSta0\\Default, READ_CONTROL) error {}", err()));
        }
        let sd = security_descriptor(d);
        unsafe { CloseDesktop(d) };
        sd
    });
    unsafe { CloseWindowStation(ws) };
    Ok((station_sd?, desktop_sd??))
}

/// Process-wide lock serialising all host tests that touch the station/desktop.
#[cfg(test)]
pub(crate) fn host_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static HOST_LOCK: Mutex<()> = Mutex::new(());
    HOST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appcontainer::{
        RestrictedSpawnOptions, ensure_appcontainer_profile, spawn_restricted_in_appcontainer,
    };
    use crate::job::SandboxJob;
    use crate::token::{create_restricted_token, token_is_appcontainer};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcessToken, ResumeThread, TerminateProcess,
    };

    fn host_lock() -> std::sync::MutexGuard<'static, ()> {
        super::host_test_lock()
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("code-sbx-h19-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn station_name_formatting() {
        assert_eq!(station_name_for_luid(0, 0x3e7), "Service-0x0-3e7$");
        assert_eq!(station_name_for_luid(0, 0x1A2B_3C4D), "Service-0x0-1a2b3c4d$");
        assert_eq!(station_name_for_luid(1, 0xdead_beef), "Service-0x1-deadbeef$");
    }

    #[test]
    fn crash_file_names_contain_station() {
        let dir = Path::new(r"C:\x\data\host-state");
        let (a, b) = crash_paths(dir, "Service-0x0-1a2b3c$");
        assert_eq!(a.file_name().unwrap(), "h19-Service-0x0-1a2b3c.sddl");
        assert_eq!(b.file_name().unwrap(), "h19-Service-0x0-1a2b3c.dacl.bin");
        let (c, _) = crash_paths(dir, "Service-0x0-ffff$");
        assert_ne!(a, c, "per station, never shared");
        assert_eq!(a.parent().unwrap(), dir);
    }

    #[test]
    fn snapshot_compare_detects_one_byte() {
        let a = Snapshot { sddl: "O:BAG:SYD:(A;;GA;;;WD)".into(), dacl: vec![1, 2, 3, 4, 5] };
        assert!(compare_snapshots(&a, &a.clone()).is_ok());
        let mut b = a.clone();
        b.dacl[3] ^= 1;
        let e = compare_snapshots(&a, &b).unwrap_err();
        assert!(e.contains("byte 3"), "{e}");
        let mut c = a.clone();
        c.sddl.push('x');
        assert!(compare_snapshots(&a, &c).is_err());
        let mut d = a.clone();
        d.dacl.push(0);
        assert!(compare_snapshots(&a, &d).is_err());
    }

    #[test]
    fn station_found_by_enumeration_or_created() {
        let names = vec!["WinSta0".to_string(), "Service-0x0-3E7$".to_string()];
        assert_eq!(find_station(&names, "service-0x0-3e7$").map(String::as_str), Some("Service-0x0-3E7$"));
        assert!(find_station(&names, "Service-0x0-1709f9aa$").is_none());
        assert!(find_station(&[], "Service-0x0-1$").is_none());
    }

    #[test]
    fn missing_station_is_polled_then_refused_with_a_clear_message() {
        let mut tries = 0;
        let r: Result<u8, String> = wait_for_station(
            || {
                tries += 1;
                Ok(None)
            },
            Duration::ZERO,
            Duration::from_millis(1),
            "Service-0x0-2e5e5$",
        );
        let e = r.unwrap_err();
        assert!(tries >= 1);
        assert!(e.contains("Service-0x0-2e5e5$") && e.contains("is missing right now"), "{e}");
        assert!(e.contains("Wait a few minutes") && e.contains("sign out of Windows"), "{e}");
    }

    #[test]
    fn a_station_that_appears_while_polling_is_used() {
        let mut tries = 0;
        let r = wait_for_station(
            || {
                tries += 1;
                Ok(if tries == 3 { Some("station") } else { None })
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
            "x$",
        );
        assert_eq!(r.unwrap(), "station");
        assert_eq!(tries, 3);
        // an open error is passed on at once
        let e = wait_for_station::<u8>(|| Err("access denied".into()), Duration::from_secs(5), Duration::from_millis(1), "x$")
            .unwrap_err();
        assert_eq!(e, "access denied");
    }

    #[test]
    fn default_only_station_access_list_is_recognised() {
        let ace = |t: u8, mask: u32, sid: u8| {
            let mut v = vec![t, 0, 12, 0];
            v.extend_from_slice(&mask.to_le_bytes());
            v.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, sid]);
            ace_key(&v)
        };
        let default = vec![ace(0, 0x1000_0000, 1), ace(0, 0x1000_0000, 2), ace(0, 0xA000_0000, 3)];
        // the 88-byte case: only default entries
        assert!(station_has_only_default_entries(&default[..2], &default));
        // Windows' own list has entries the default list lacks
        let mut windows_own = default.clone();
        windows_own.push(ace(0, 0xF037F, 4));
        assert!(!station_has_only_default_entries(&windows_own, &default));
        // same SID but another mask is not a default entry
        assert!(!station_has_only_default_entries(&[ace(0, 0xF037F, 1)], &default));
        // flags and size do not matter
        let mut flagged = vec![0u8, 3, 99, 0];
        flagged.extend_from_slice(&0x1000_0000u32.to_le_bytes());
        flagged.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 1]);
        assert!(station_has_only_default_entries(&[ace_key(&flagged)], &default[..1]));
    }
    #[test]
    fn winsta0_copy_refusal_rules() {
        assert!(winsta0_dacl_refusal(17, false).is_none());
        assert!(winsta0_dacl_refusal(10, false).is_none());
        let few = winsta0_dacl_refusal(9, false).unwrap();
        assert!(few.contains("only 9 entries"), "{few}");
        assert!(winsta0_dacl_refusal(0, false).is_some());
        assert!(winsta0_dacl_refusal(17, true).unwrap().contains("only default entries"));
    }

    #[test]
    fn enum_desktops_false_with_no_error_and_no_names_is_an_empty_list() {
        assert!(!enum_desktops_failed(1, false, 0));
        assert!(!enum_desktops_failed(1, true, 0));
        assert!(!enum_desktops_failed(0, true, 0), "no desktops: FALSE and error 0");
        assert!(enum_desktops_failed(0, true, 5), "real error");
        assert!(enum_desktops_failed(0, false, 0), "names seen but FALSE: not trusted");
        assert!(enum_desktops_failed(0, true, 183));
    }

    #[test]
    fn created_station_name_must_match() {
        assert!(created_name_ok("Service-0x0-CDCAF$", "service-0x0-cdcaf$"));
        assert!(!created_name_ok("Service-0x0-cdcae$", "Service-0x0-cdcaf$"));
        assert!(!created_name_ok("WinSta0", "Service-0x0-cdcaf$"));
    }

    #[test]
    fn release_treats_only_an_unlisted_station_as_gone() {
        assert!(station_removed_by_windows(true, false));
        assert!(!station_removed_by_windows(true, true), "still listed: a real problem");
        assert!(!station_removed_by_windows(false, false));
    }

    /// Read-only: no code-sbx desktop and no copy of our ACE remain in the session's station.
    #[test]
    #[ignore = "host: H19"]
    fn host_state_is_clean() {
        let _h = host_lock();
        let st = Station::open_session().unwrap();
        println!("SDDL hash now: {}", st.snapshot().unwrap().sddl_hash());
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
    }

    /// ACE absent and the station differs from the crash file: nothing of ours to undo, the files go (read-only on the station).
    #[test]
    #[ignore = "host: H19"]
    fn host_stale_crash_files_of_a_recreated_station_are_removed() {
        let _h = host_lock();
        let root = temp_root("stale");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        assert_eq!(st.count_ours().unwrap(), 0, "needs a station without our ACE (no live session)");
        let before = st.snapshot().unwrap();
        let dir = host_state_dir(&root);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = crash_paths(&dir, &st.name);
        std::fs::write(&paths.0, "O:SYD:(A;;GA;;;WD)").unwrap();
        std::fs::write(&paths.1, [0u8; 88]).unwrap();
        let msg = recover_locked(&root, &st).unwrap();
        assert!(msg.starts_with(STALE_RECREATED) && msg.contains("stale crash files removed"), "{msg}");
        assert!(!paths.0.exists() && !paths.1.exists());
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "host: H19"]
    fn host_add_remove_round_trip_is_byte_identical() {
        let _h = host_lock();
        let root = temp_root("rt");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        println!("SDDL hash before: {}", before.sddl_hash());
        assert_eq!(st.count_ours().unwrap(), 0);
        let mut g = AceGuard::attach(&root).unwrap();
        assert_eq!(st.count_ours().unwrap(), 1);
        let (f1, f2) = crash_paths(&host_state_dir(&root), &st.name);
        assert!(f1.exists() && f2.exists());
        assert_eq!(std::fs::read(&f2).unwrap(), before.dacl);
        let msg = g.release().unwrap();
        println!("{msg}");
        let after = st.snapshot().unwrap();
        compare_snapshots(&before, &after).unwrap();
        println!("SDDL hash after: {}", after.sddl_hash());
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(!f1.exists() && !f2.exists());
        drop(g);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "host: H19"]
    fn host_leftover_recovery_is_byte_identical() {
        let _h = host_lock();
        let root = temp_root("rec");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let g = AceGuard::attach(&root).unwrap();
        g.abandon();
        assert_eq!(st.count_ours().unwrap(), 1, "leftover ACE present");
        let report = recover(&root).unwrap();
        println!("{report}");
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.count_ours().unwrap(), 0);
        let (f1, f2) = crash_paths(&host_state_dir(&root), &st.name);
        assert!(!f1.exists() && !f2.exists());
        // a second recover has nothing to do
        assert_eq!(recover(&root).unwrap(), "nothing to recover");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "host: H19"]
    fn host_end_to_end_child_on_our_desktop() {
        let _h = host_lock();
        let _p = crate::profile_test_lock();
        let root = temp_root("e2e");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        println!("SDDL hash before: {}", before.sddl_hash());
        let (ac, _) = ensure_appcontainer_profile().expect("profile");
        let token = create_restricted_token(&ac).expect("token");
        let desk = SandboxDesktop::create(&root, &ac).unwrap();
        assert!(desk.desktop_name.starts_with("code-sbx-"));
        assert_eq!(st.code_desktops().unwrap(), 1);

        let job = SandboxJob::create().expect("job");
        let cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let opts = RestrictedSpawnOptions {
            exe_path: &cmd,
            cmdline: "cmd.exe /c exit 7",
            cwd: Some(Path::new(r"C:\Windows\System32")),
            job: Some(job.handle()),
            stdio: None,
            inherit_handles: &[],
            pseudo_console: None,
            env_block: None,
            extra_flags: 0,
            no_window: true,
        };
        let lp = desk.lp_desktop();
        let child = spawn_restricted_in_appcontainer(&token, &ac, Some(&lp), &opts).expect("spawn");
        let mut raw: HANDLE = null_mut();
        let ok = unsafe { OpenProcessToken(child.process.as_raw(), TOKEN_QUERY, &raw mut raw) };
        let tok = crate::OwnedHandle::from_raw(raw).filter(|_| ok != 0);
        let verdict = tok.as_ref().map(token_is_appcontainer);
        if verdict != Some(Ok(true)) {
            unsafe { TerminateProcess(child.process.as_raw(), 1) };
        }
        assert_eq!(verdict, Some(Ok(true)), "child token is AppContainer");
        assert_ne!(unsafe { ResumeThread(child.thread.as_raw()) }, u32::MAX);
        let w = unsafe { WaitForSingleObject(child.process.as_raw(), 20_000) };
        if w != 0 {
            unsafe { TerminateProcess(child.process.as_raw(), 1) };
        }
        assert_eq!(w, 0, "child finished");
        let mut code = 0u32;
        assert_ne!(unsafe { GetExitCodeProcess(child.process.as_raw(), &mut code) }, 0);
        assert_eq!(code, 7, "child exit code on our desktop");
        drop(child);
        drop(job);

        let msg = desk.teardown().unwrap();
        println!("{msg}");
        let after = st.snapshot().unwrap();
        compare_snapshots(&before, &after).unwrap();
        println!("SDDL hash after: {}", after.sddl_hash());
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
