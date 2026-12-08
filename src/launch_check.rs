//! Launch self-test pieces (M008 Step 6a; rules section 2.4, fail closed).
//!
//! Host side: `AccessCheck` with the restricted sandbox token on `WinSta0`, `WinSta0\Default` and
//! our station. In-sandbox side: the result line printed by the hidden `code-sbx __probe`
//! subcommand (`probe.rs`) and the parser/judge for it. Everything that decides pass or fail is a
//! pure function here so it can be unit tested.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    AccessCheck, DuplicateTokenEx, GENERIC_MAPPING, PRIVILEGE_SET, SecurityImpersonation,
    TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TokenImpersonation,
};

use crate::desktop::{Station, security_descriptor, winsta0_descriptors};
use crate::{OwnedHandle, last_win32_error};

/// Rights the sandbox must have on our station after the H19 ACE (S23).
pub const STATION_EXPECTED: u32 = 0x0002_0026;
/// Object-specific bits of a window station / desktop (everything but the standard rights).
const STATION_SPECIFIC: u32 = 0x3FF;
/// ACCESSCLIPBOARD | ACCESSGLOBALATOMS: the ALL APPLICATION PACKAGES default on every station.
/// The sandbox job limits READCLIPBOARD and GLOBALATOMS (UI limits 0xFB) neutralise exactly
/// these two, and the real `OpenWindowStationW("WinSta0")` still fails (S23, probe).
const STATION_NEUTRALISED: u32 = 0x4 | 0x20;
const DESKTOP_SPECIFIC: u32 = 0x1FF;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

const STATION_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 0x0002_0000 | 0x1 | 0x100 | 0x2,
    GenericWrite: 0x0002_0000 | 0x8 | 0x10,
    GenericExecute: 0x0002_0000 | 0x20 | 0x40 | 0x4 | 0x200,
    GenericAll: 0x000F_0000 | 0x37F,
};

const DESKTOP_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 0x0002_0000 | 0x1 | 0x40,
    GenericWrite: 0x0002_0000 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x80,
    GenericExecute: 0x0002_0000 | 0x100,
    GenericAll: 0x000F_0000 | 0x1FF,
};

// ------------------------------------------------------------------ check items

/// One line of the launch self-test report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl CheckItem {
    fn new(name: &str, ok: bool, detail: impl Into<String>) -> Self {
        Self { name: name.to_string(), ok, detail: detail.into() }
    }
}

/// Failed items as `name (detail)`, joined for an error message.
pub fn failure_summary(items: &[CheckItem]) -> String {
    items
        .iter()
        .filter(|i| !i.ok)
        .map(|i| format!("{} ({})", i.name, i.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

// ------------------------------------------------------------------ host side

/// Effective rights (AccessCheck, MAXIMUM_ALLOWED) of the sandbox token on the three objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMasks {
    pub winsta0: u32,
    pub default_desktop: u32,
    pub station: u32,
}

fn impersonation_token(primary: HANDLE) -> Result<OwnedHandle, String> {
    let mut raw: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateTokenEx(
            primary,
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
            std::ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &raw mut raw,
        )
    };
    if ok == 0 {
        return Err(format!("DuplicateTokenEx(impersonation) failed: {}", last_win32_error()));
    }
    OwnedHandle::from_raw(raw).ok_or_else(|| "DuplicateTokenEx returned null".to_string())
}

fn effective_rights(sd: &[u64], token: HANDLE, mapping: &GENERIC_MAPPING) -> Result<u32, String> {
    let mut granted = 0u32;
    let mut status = 0i32;
    let mut privs: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
    let mut privs_len = size_of::<PRIVILEGE_SET>() as u32;
    let ok = unsafe {
        AccessCheck(
            sd.as_ptr().cast::<c_void>().cast_mut(),
            token,
            MAXIMUM_ALLOWED,
            mapping,
            &raw mut privs,
            &raw mut privs_len,
            &raw mut granted,
            &raw mut status,
        )
    };
    if ok == 0 {
        let e = unsafe { GetLastError() };
        if e == 5 {
            return Ok(0);
        }
        return Err(format!("AccessCheck error {e}"));
    }
    Ok(if status != 0 { granted } else { 0 })
}

/// AccessCheck of the sandbox token on WinSta0, WinSta0\Default and `station`. `token` must be the
/// real token of a sandbox process (AppContainer + deny-only logon SID): the non-AppContainer
/// restricted token alone would add owner rights and the user-level station rights.
pub fn host_masks(token: &OwnedHandle, station: &Station) -> Result<HostMasks, String> {
    let imp = impersonation_token(token.as_raw())?;
    let (w0, def) = winsta0_descriptors()?;
    let st = security_descriptor(station.handle())?;
    Ok(HostMasks {
        winsta0: effective_rights(&w0, imp.as_raw(), &STATION_MAPPING)?,
        default_desktop: effective_rights(&def, imp.as_raw(), &DESKTOP_MAPPING)?,
        station: effective_rights(&st, imp.as_raw(), &STATION_MAPPING)?,
    })
}

/// Judge the host-side masks: WinSta0 and Default must grant no object-specific right (WinSta0 may
/// keep the two job-neutralised ones), our station must grant exactly `STATION_EXPECTED`.
pub fn judge_host_masks(m: &HostMasks) -> Vec<CheckItem> {
    vec![
        CheckItem::new(
            "host.winsta0_denied",
            m.winsta0 & STATION_SPECIFIC & !STATION_NEUTRALISED == 0,
            format!("rights 0x{:08X}", m.winsta0),
        ),
        CheckItem::new(
            "host.winsta0_default_denied",
            m.default_desktop & DESKTOP_SPECIFIC == 0,
            format!("rights 0x{:08X}", m.default_desktop),
        ),
        CheckItem::new(
            "host.station_rights_exact",
            m.station == STATION_EXPECTED,
            format!("rights 0x{:08X}, expected 0x{STATION_EXPECTED:08X}", m.station),
        ),
    ]
}

// ------------------------------------------------------------------ probe result line

pub const PROBE_PREFIX: &str = "CODESBX_PROBE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeItem {
    Winsta0,
    DefaultDesktop,
    Clipboard,
    Canary,
}

impl ProbeItem {
    pub const ALL: [ProbeItem; 4] =
        [ProbeItem::Winsta0, ProbeItem::DefaultDesktop, ProbeItem::Clipboard, ProbeItem::Canary];

    pub fn key(self) -> &'static str {
        match self {
            ProbeItem::Winsta0 => "winsta0",
            ProbeItem::DefaultDesktop => "default_desktop",
            ProbeItem::Clipboard => "clipboard",
            ProbeItem::Canary => "canary",
        }
    }

    fn from_key(k: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|i| i.key() == k)
    }
}

/// What one in-sandbox attempt did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The call failed with this Win32 error (the wanted result).
    Blocked(u32),
    /// Clipboard opened but no data was returned (also accepted).
    Empty,
    /// The call succeeded: isolation hole.
    Open,
    /// The attempt failed in an unexpected way (inconclusive, fails closed).
    Error(u32),
}

impl Outcome {
    pub fn render(self) -> String {
        match self {
            Outcome::Blocked(e) => format!("blocked:{e}"),
            Outcome::Empty => "empty".into(),
            Outcome::Open => "open".into(),
            Outcome::Error(e) => format!("error:{e}"),
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "empty" => return Some(Outcome::Empty),
            "open" => return Some(Outcome::Open),
            _ => {}
        }
        let (kind, num) = s.split_once(':')?;
        let n: u32 = num.parse().ok()?;
        match kind {
            "blocked" => Some(Outcome::Blocked(n)),
            "error" => Some(Outcome::Error(n)),
            _ => None,
        }
    }

    /// Whether this outcome counts as isolated for `item`.
    pub fn passes(self, item: ProbeItem) -> bool {
        match self {
            Outcome::Blocked(_) => true,
            Outcome::Empty => item == ProbeItem::Clipboard,
            Outcome::Open | Outcome::Error(_) => false,
        }
    }
}

/// The one-line machine-readable probe result.
pub fn format_probe_line(items: &[(ProbeItem, Outcome)]) -> String {
    let mut s = format!("{PROBE_PREFIX} v1");
    for (i, o) in items {
        s.push_str(&format!(" {}={}", i.key(), o.render()));
    }
    s
}

/// Parse the probe output. Fails closed: exactly one result line, version 1, all four items
/// exactly once, no unknown keys.
pub fn parse_probe_output(text: &str) -> Result<Vec<(ProbeItem, Outcome)>, String> {
    let lines: Vec<&str> =
        text.lines().map(str::trim).filter(|l| l.starts_with(PROBE_PREFIX)).collect();
    let line = match lines.as_slice() {
        [] => return Err("no probe result line in the output".into()),
        [one] => *one,
        _ => return Err("more than one probe result line".into()),
    };
    let mut toks = line.split_whitespace();
    toks.next();
    if toks.next() != Some("v1") {
        return Err("unsupported probe result version".into());
    }
    let mut got: Vec<(ProbeItem, Outcome)> = Vec::new();
    for t in toks {
        let (k, v) = t.split_once('=').ok_or_else(|| format!("malformed token `{t}`"))?;
        let item = ProbeItem::from_key(k).ok_or_else(|| format!("unknown probe item `{k}`"))?;
        let out = Outcome::parse(v).ok_or_else(|| format!("malformed outcome `{v}` for {k}"))?;
        if got.iter().any(|(i, _)| *i == item) {
            return Err(format!("probe item `{k}` appears twice"));
        }
        got.push((item, out));
    }
    for i in ProbeItem::ALL {
        if !got.iter().any(|(g, _)| *g == i) {
            return Err(format!("probe item `{}` missing", i.key()));
        }
    }
    Ok(got)
}

/// Turn probe outcomes into report items. The canary passes only on access denied (error 5): any
/// other failure (for example file not found) proves nothing. `force_fail` (tests) pretends that
/// one item succeeded.
pub fn judge_probe(
    outcomes: &[(ProbeItem, Outcome)],
    force_fail: Option<ProbeItem>,
) -> Vec<CheckItem> {
    outcomes
        .iter()
        .map(|(item, out)| {
            let mut out = *out;
            if force_fail == Some(*item) {
                out = Outcome::Open;
            }
            let ok = match (item, out) {
                (ProbeItem::Canary, Outcome::Blocked(e)) => e == 5,
                _ => out.passes(*item),
            };
            CheckItem::new(&format!("probe.{}", item.key()), ok, out.render())
        })
        .collect()
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn all(o: Outcome) -> Vec<(ProbeItem, Outcome)> {
        ProbeItem::ALL.iter().map(|i| (*i, o)).collect()
    }

    #[test]
    fn line_round_trip() {
        let items = vec![
            (ProbeItem::Winsta0, Outcome::Blocked(5)),
            (ProbeItem::DefaultDesktop, Outcome::Blocked(2)),
            (ProbeItem::Clipboard, Outcome::Empty),
            (ProbeItem::Canary, Outcome::Blocked(5)),
        ];
        let line = format_probe_line(&items);
        assert_eq!(
            line,
            "CODESBX_PROBE v1 winsta0=blocked:5 default_desktop=blocked:2 clipboard=empty canary=blocked:5"
        );
        assert_eq!(parse_probe_output(&format!("noise\r\n{line}\r\n")).unwrap(), items);
    }

    #[test]
    fn parser_fails_closed() {
        let ok = format_probe_line(&all(Outcome::Blocked(5)));
        assert!(parse_probe_output("").is_err());
        assert!(parse_probe_output("hello").is_err());
        assert!(parse_probe_output(&format!("{ok}\n{ok}")).is_err());
        assert!(parse_probe_output(&ok.replace("v1", "v2")).is_err());
        assert!(parse_probe_output(&ok.replace(" canary=blocked:5", "")).is_err());
        assert!(parse_probe_output(&format!("{ok} canary=blocked:5")).is_err());
        assert!(parse_probe_output(&format!("{ok} extra=blocked:5")).is_err());
        assert!(parse_probe_output(&ok.replace("blocked:5", "blocked:x")).is_err());
        assert!(parse_probe_output(&ok.replace("winsta0=blocked:5", "winsta0")).is_err());
    }

    #[test]
    fn judge_accepts_blocked_and_rejects_open() {
        let good = judge_probe(&all(Outcome::Blocked(5)), None);
        assert!(good.iter().all(|i| i.ok), "{good:?}");

        let mut mixed = all(Outcome::Blocked(5));
        mixed[1].1 = Outcome::Open;
        let r = judge_probe(&mixed, None);
        assert_eq!(failure_summary(&r), "probe.default_desktop (open)");

        // clipboard may return nothing; the other items may not
        let mut c = all(Outcome::Blocked(5));
        c[2].1 = Outcome::Empty;
        assert!(judge_probe(&c, None).iter().all(|i| i.ok));
        let mut w = all(Outcome::Blocked(5));
        w[0].1 = Outcome::Empty;
        assert!(!judge_probe(&w, None)[0].ok);

        // inconclusive errors and a canary that is merely missing fail closed
        let mut e = all(Outcome::Blocked(5));
        e[3].1 = Outcome::Error(2);
        assert!(!judge_probe(&e, None)[3].ok);
        let mut nf = all(Outcome::Blocked(5));
        nf[3].1 = Outcome::Blocked(2);
        assert!(!judge_probe(&nf, None)[3].ok);
    }

    #[test]
    fn force_fail_marks_exactly_one_item() {
        let r = judge_probe(&all(Outcome::Blocked(5)), Some(ProbeItem::Clipboard));
        assert_eq!(failure_summary(&r), "probe.clipboard (open)");
    }

    #[test]
    fn host_masks_judged_exactly() {
        let good = HostMasks { winsta0: 0, default_desktop: 0, station: 0x20026 };
        assert!(judge_host_masks(&good).iter().all(|i| i.ok));
        // standard rights alone on WinSta0 are not a hole
        let std_only = HostMasks { winsta0: 0x20000, default_desktop: 0x20000, station: 0x20026 };
        assert!(judge_host_masks(&std_only).iter().all(|i| i.ok));
        // the two job-neutralised default rights are tolerated on WinSta0
        let atoms = HostMasks { winsta0: 0x24, default_desktop: 0, station: 0x20026 };
        assert!(judge_host_masks(&atoms).iter().all(|i| i.ok));
        let bad = HostMasks { winsta0: 0x200, default_desktop: 0, station: 0x20026 };
        assert_eq!(failure_summary(&judge_host_masks(&bad)), "host.winsta0_denied (rights 0x00000200)");
        let bad = HostMasks { winsta0: 0x26, default_desktop: 0, station: 0x20026 };
        assert!(!judge_host_masks(&bad)[0].ok, "READATTRIBUTES on WinSta0 is a hole");
        let bad = HostMasks { winsta0: 0, default_desktop: 0x1, station: 0x20026 };
        assert!(!judge_host_masks(&bad)[1].ok);
        for st in [0x20024u32, 0x20327, 0x2002E, 0] {
            let m = HostMasks { winsta0: 0, default_desktop: 0, station: st };
            assert!(!judge_host_masks(&m)[2].ok, "0x{st:X}");
        }
    }
}
