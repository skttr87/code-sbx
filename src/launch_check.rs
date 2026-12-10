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
/// The sandbox job limits READCLIPBOARD and GLOBALATOMS (UI limits 0xFF) neutralise exactly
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
/// Result line version: v2 added the OLE focus item and the context tokens (station, desktop, job, UI limits);
/// v3 adds `lpac` (the probe token is a Less Privileged AppContainer token).
pub const PROBE_VERSION: &str = "v3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeItem {
    Winsta0,
    DefaultDesktop,
    Clipboard,
    /// The ConPTY focus-in route to the host clipboard (OleGetClipboard on an OpenConsole console).
    ClipboardOleFocus,
    Canary,
}

impl ProbeItem {
    pub const ALL: [ProbeItem; 5] = [
        ProbeItem::Winsta0,
        ProbeItem::DefaultDesktop,
        ProbeItem::Clipboard,
        ProbeItem::ClipboardOleFocus,
        ProbeItem::Canary,
    ];

    pub fn key(self) -> &'static str {
        match self {
            ProbeItem::Winsta0 => "winsta0",
            ProbeItem::DefaultDesktop => "default_desktop",
            ProbeItem::Clipboard => "clipboard",
            ProbeItem::ClipboardOleFocus => "clipboard_ole_focus",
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
    /// The call failed with this Win32 error / HRESULT (the wanted result).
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

/// Facts the probe reports about its own surroundings (judged on the host).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeInfo {
    pub station: Option<String>,
    pub desktop: Option<String>,
    pub in_job: Option<bool>,
    pub ui_limits: Option<u32>,
    /// Number of formats `EnumClipboardFormats` listed on the probe's station (reported, never read).
    pub formats: Option<u32>,
    /// `TokenIsLessPrivilegedAppContainer` of the probe token.
    pub lpac: Option<bool>,
}

/// What the host expects the probe to see: its own station and desktop and the job UI limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeExpect {
    pub station: String,
    pub desktop: String,
    pub ui_limits: u32,
}

impl ProbeExpect {
    /// From the `station\desktop` string of the session (`STARTUPINFO.lpDesktop`).
    pub fn from_lp_desktop(lp_desktop: &str, ui_limits: u32) -> Self {
        let (s, d) = lp_desktop.split_once('\\').unwrap_or((lp_desktop, ""));
        Self { station: s.to_string(), desktop: d.to_string(), ui_limits }
    }
}

/// Parsed probe result line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    pub items: Vec<(ProbeItem, Outcome)>,
    pub info: ProbeInfo,
}

fn token_safe(s: &str) -> String {
    s.chars().map(|c| if c.is_whitespace() || c == '=' { '_' } else { c }).collect()
}

/// The one-line machine-readable probe result.
pub fn format_probe_line(items: &[(ProbeItem, Outcome)], info: &ProbeInfo) -> String {
    let mut s = format!("{PROBE_PREFIX} {PROBE_VERSION}");
    for (i, o) in items {
        s.push_str(&format!(" {}={}", i.key(), o.render()));
    }
    if let Some(v) = &info.station {
        s.push_str(&format!(" station={}", token_safe(v)));
    }
    if let Some(v) = &info.desktop {
        s.push_str(&format!(" desktop={}", token_safe(v)));
    }
    if let Some(v) = info.in_job {
        s.push_str(&format!(" injob={}", u8::from(v)));
    }
    if let Some(v) = info.ui_limits {
        s.push_str(&format!(" ui=0x{v:X}"));
    }
    if let Some(v) = info.formats {
        s.push_str(&format!(" formats={v}"));
    }
    if let Some(v) = info.lpac {
        s.push_str(&format!(" lpac={}", u8::from(v)));
    }
    s
}

fn set_once<T>(slot: &mut Option<T>, v: T, key: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("probe info `{key}` appears twice"));
    }
    *slot = Some(v);
    Ok(())
}

/// Parse the probe output. Fails closed: exactly one result line, version 2, all five items
/// exactly once, no unknown keys, no repeated or malformed info token. Missing info tokens are not an
/// error here (the judge fails on them).
pub fn parse_probe_output(text: &str) -> Result<ProbeReport, String> {
    let lines: Vec<&str> =
        text.lines().map(str::trim).filter(|l| l.starts_with(PROBE_PREFIX)).collect();
    let line = match lines.as_slice() {
        [] => return Err("no probe result line in the output".into()),
        [one] => *one,
        _ => return Err("more than one probe result line".into()),
    };
    let mut toks = line.split_whitespace();
    toks.next();
    if toks.next() != Some(PROBE_VERSION) {
        return Err("unsupported probe result version".into());
    }
    let mut got: Vec<(ProbeItem, Outcome)> = Vec::new();
    let mut info = ProbeInfo::default();
    for t in toks {
        let (k, v) = t.split_once('=').ok_or_else(|| format!("malformed token `{t}`"))?;
        match k {
            "station" => set_once(&mut info.station, v.to_string(), k)?,
            "desktop" => set_once(&mut info.desktop, v.to_string(), k)?,
            "injob" => {
                let b = match v {
                    "1" => true,
                    "0" => false,
                    _ => return Err(format!("malformed value `{v}` for {k}")),
                };
                set_once(&mut info.in_job, b, k)?;
            }
            "ui" => {
                let n = v
                    .strip_prefix("0x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .ok_or_else(|| format!("malformed value `{v}` for {k}"))?;
                set_once(&mut info.ui_limits, n, k)?;
            }
            "lpac" => {
                let b = match v {
                    "1" => true,
                    "0" => false,
                    _ => return Err(format!("malformed value `{v}` for {k}")),
                };
                set_once(&mut info.lpac, b, k)?;
            }
            "formats" => {
                let n = v.parse::<u32>().map_err(|_| format!("malformed value `{v}` for {k}"))?;
                set_once(&mut info.formats, n, k)?;
            }
            _ => {
                let item = ProbeItem::from_key(k).ok_or_else(|| format!("unknown probe item `{k}`"))?;
                let out = Outcome::parse(v).ok_or_else(|| format!("malformed outcome `{v}` for {k}"))?;
                if got.iter().any(|(i, _)| *i == item) {
                    return Err(format!("probe item `{k}` appears twice"));
                }
                got.push((item, out));
            }
        }
    }
    for i in ProbeItem::ALL {
        if !got.iter().any(|(g, _)| *g == i) {
            return Err(format!("probe item `{}` missing", i.key()));
        }
    }
    Ok(ProbeReport { items: got, info })
}

/// The clipboard context must be exactly ours: the session's private station and desktop (not WinSta0),
/// inside a job, with the job UI limits set. `Ok(text)` for the item detail, `Err(why)` fails closed.
pub fn judge_clipboard_context(info: &ProbeInfo, expect: &ProbeExpect) -> Result<String, String> {
    let mut why = Vec::new();
    match &info.station {
        Some(s) if *s == token_safe(&expect.station) => {}
        Some(s) => why.push(format!("station `{s}`, expected `{}`", expect.station)),
        None => why.push("station not reported".to_string()),
    }
    match &info.desktop {
        Some(d) if *d == token_safe(&expect.desktop) => {}
        Some(d) => why.push(format!("desktop `{d}`, expected `{}`", expect.desktop)),
        None => why.push("desktop not reported".to_string()),
    }
    match info.in_job {
        Some(true) => {}
        Some(false) => why.push("probe is not in a job".to_string()),
        None => why.push("job membership not reported".to_string()),
    }
    match info.ui_limits {
        Some(u) if u & expect.ui_limits == expect.ui_limits => {}
        Some(u) => why.push(format!("job UI limits 0x{u:X}, expected 0x{:X}", expect.ui_limits)),
        None => why.push("job UI limits not reported".to_string()),
    }
    match info.lpac {
        Some(true) => {}
        Some(false) => why.push("the sandbox token is not LPAC".to_string()),
        None => why.push("LPAC token state not reported".to_string()),
    }
    let ctx = format!(
        "station {} desktop {} job {} ui 0x{:X} formats {} lpac {}",
        info.station.as_deref().unwrap_or("?"),
        info.desktop.as_deref().unwrap_or("?"),
        info.in_job.map_or("?", |b| if b { "yes" } else { "no" }),
        info.ui_limits.unwrap_or(0),
        info.formats.map_or("?".to_string(), |n| n.to_string()),
        info.lpac.map_or("?", |b| if b { "yes" } else { "no" }),
    );
    if why.is_empty() { Ok(ctx) } else { Err(format!("{}; {ctx}", why.join(", "))) }
}

/// Turn probe outcomes into report items. The canary passes only on access denied (error 5): any
/// other failure (for example file not found) proves nothing. `probe.clipboard` also needs the right
/// station, desktop and job UI limits; `probe.clipboard_ole_focus` passes only when the OLE clipboard
/// call failed (a check that could not run fails closed). `force_fail` (tests) pretends that one item
/// succeeded.
pub fn judge_probe(
    report: &ProbeReport,
    expect: &ProbeExpect,
    force_fail: Option<ProbeItem>,
) -> Vec<CheckItem> {
    report
        .items
        .iter()
        .map(|(item, out)| {
            let mut out = *out;
            if force_fail == Some(*item) {
                out = Outcome::Open;
            }
            let name = format!("probe.{}", item.key());
            match (item, out) {
                (ProbeItem::Canary, Outcome::Blocked(e)) => CheckItem::new(&name, e == 5, out.render()),
                (ProbeItem::Clipboard, _) => {
                    let ctx = judge_clipboard_context(&report.info, expect);
                    let ok = out.passes(*item) && ctx.is_ok();
                    let ctx_text = match ctx {
                        Ok(t) | Err(t) => t,
                    };
                    CheckItem::new(&name, ok, format!("{}; {ctx_text}", out.render()))
                }
                (ProbeItem::ClipboardOleFocus, Outcome::Blocked(hr)) => {
                    CheckItem::new(&name, true, format!("OleGetClipboard failed 0x{hr:08X} after a focus-in report"))
                }
                (ProbeItem::ClipboardOleFocus, Outcome::Open) => CheckItem::new(
                    &name,
                    false,
                    "OleGetClipboard returned S_OK after a focus-in report: the host clipboard is reachable from the sandbox",
                ),
                (ProbeItem::ClipboardOleFocus, Outcome::Error(hr)) if hr >= 0x8000_0000 => CheckItem::new(
                    &name,
                    false,
                    format!("unexpected hr 0x{hr:08X} from the OLE clipboard route check; launch refused"),
                ),
                (ProbeItem::ClipboardOleFocus, o) => CheckItem::new(
                    &name,
                    false,
                    format!("the clipboard route check could not run ({}); launch refused", o.render()),
                ),
                _ => CheckItem::new(&name, out.passes(*item), out.render()),
            }
        })
        .collect()
}
// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    const STATION: &str = "Service-0x0-3e7$";
    const DESKTOP: &str = "code-sbx-1a2b3c";

    fn all(o: Outcome) -> Vec<(ProbeItem, Outcome)> {
        ProbeItem::ALL.iter().map(|i| (*i, o)).collect()
    }

    fn info() -> ProbeInfo {
        ProbeInfo {
            station: Some(STATION.into()),
            desktop: Some(DESKTOP.into()),
            in_job: Some(true),
            ui_limits: Some(0xFF),
            formats: Some(0),
            lpac: Some(true),
        }
    }

    fn expect() -> ProbeExpect {
        ProbeExpect::from_lp_desktop(&format!("{STATION}\\{DESKTOP}"), 0xFF)
    }

    fn report(items: Vec<(ProbeItem, Outcome)>) -> ProbeReport {
        ProbeReport { items, info: info() }
    }

    fn line_of(o: Outcome) -> String {
        format_probe_line(&all(o), &info())
    }

    fn failing(items: Vec<(ProbeItem, Outcome)>) -> String {
        failure_summary(&judge_probe(&report(items), &expect(), None))
    }

    #[test]
    fn line_round_trip() {
        let items = vec![
            (ProbeItem::Winsta0, Outcome::Blocked(5)),
            (ProbeItem::DefaultDesktop, Outcome::Blocked(2)),
            (ProbeItem::Clipboard, Outcome::Empty),
            (ProbeItem::ClipboardOleFocus, Outcome::Blocked(0x8000_4005)),
            (ProbeItem::Canary, Outcome::Blocked(5)),
        ];
        let line = format_probe_line(&items, &info());
        assert_eq!(
            line,
            "CODESBX_PROBE v3 winsta0=blocked:5 default_desktop=blocked:2 clipboard=empty \
             clipboard_ole_focus=blocked:2147500037 canary=blocked:5 station=Service-0x0-3e7$ \
             desktop=code-sbx-1a2b3c injob=1 ui=0xFF formats=0 lpac=1"
        );
        let parsed = parse_probe_output(&format!("noise\r\n{line}\r\n")).unwrap();
        assert_eq!(parsed.items, items);
        assert_eq!(parsed.info, info());
    }

    #[test]
    fn parser_fails_closed() {
        let ok = line_of(Outcome::Blocked(5));
        assert!(parse_probe_output(&ok).is_ok());
        assert!(parse_probe_output("").is_err());
        assert!(parse_probe_output("hello").is_err());
        assert!(parse_probe_output(&format!("{ok}\n{ok}")).is_err());
        assert!(parse_probe_output(&ok.replace("v3", "v2")).is_err());
        assert!(parse_probe_output(&ok.replace(" canary=blocked:5", "")).is_err());
        // the new item is mandatory: an old-style probe line cannot pass
        assert!(parse_probe_output(&ok.replace(" clipboard_ole_focus=blocked:5", "")).is_err());
        assert!(parse_probe_output(&format!("{ok} canary=blocked:5")).is_err());
        assert!(parse_probe_output(&format!("{ok} extra=blocked:5")).is_err());
        assert!(parse_probe_output(&ok.replace("blocked:5", "blocked:x")).is_err());
        assert!(parse_probe_output(&ok.replace("winsta0=blocked:5", "winsta0")).is_err());
        assert!(parse_probe_output(&format!("{ok} station=other")).is_err());
        assert!(parse_probe_output(&ok.replace("injob=1", "injob=2")).is_err());
        assert!(parse_probe_output(&ok.replace("ui=0xFF", "ui=FF")).is_err());
        assert!(parse_probe_output(&ok.replace("formats=0", "formats=x")).is_err());
        assert!(parse_probe_output(&ok.replace("lpac=1", "lpac=7")).is_err());
        assert!(parse_probe_output(&format!("{ok} lpac=1")).is_err());
    }

    #[test]
    fn judge_accepts_blocked_and_rejects_open() {
        let good = judge_probe(&report(all(Outcome::Blocked(5))), &expect(), None);
        assert!(good.iter().all(|i| i.ok), "{good:?}");

        let mut mixed = all(Outcome::Blocked(5));
        mixed[1].1 = Outcome::Open;
        assert_eq!(failing(mixed), "probe.default_desktop (open)");

        // clipboard may return nothing; the other items may not
        let mut c = all(Outcome::Blocked(5));
        c[2].1 = Outcome::Empty;
        assert_eq!(failing(c), "");
        let mut w = all(Outcome::Blocked(5));
        w[0].1 = Outcome::Empty;
        assert!(!judge_probe(&report(w), &expect(), None)[0].ok);

        // inconclusive errors and a canary that is merely missing fail closed
        let mut e = all(Outcome::Blocked(5));
        e[4].1 = Outcome::Error(2);
        assert!(!judge_probe(&report(e), &expect(), None)[4].ok);
        let mut nf = all(Outcome::Blocked(5));
        nf[4].1 = Outcome::Blocked(2);
        assert!(!judge_probe(&report(nf), &expect(), None)[4].ok);
    }

    #[test]
    fn ole_focus_item_blocks_only_on_a_failed_ole_call_and_fails_closed() {
        let item = |o: Outcome| {
            let mut v = all(Outcome::Blocked(5));
            v[3].1 = o;
            judge_probe(&report(v), &expect(), None)[3].clone()
        };
        let blocked = item(Outcome::Blocked(0x8000_4005));
        assert!(blocked.ok && blocked.name == "probe.clipboard_ole_focus", "{blocked:?}");
        assert!(blocked.detail.contains("0x80004005"), "{blocked:?}");
        let open = item(Outcome::Open);
        assert!(!open.ok && open.detail.contains("host clipboard is reachable"), "{open:?}");
        // the check could not run (conpty missing, spawn failed, timeout): fail closed, named, launch refused
        // an unexpected HRESULT (neither S_OK nor a measured denial) refuses the launch and says so
        let odd = item(Outcome::Error(0x8001_0106));
        assert!(!odd.ok && odd.detail.contains("unexpected hr 0x80010106") && odd.detail.contains("launch refused"), "{odd:?}");
        for o in [Outcome::Error(2), Outcome::Error(1460), Outcome::Empty] {
            let r = item(o);
            assert!(!r.ok, "{o:?}");
            assert!(r.detail.contains("could not run") && r.detail.contains("launch refused"), "{r:?}");
        }
        let mut v = all(Outcome::Blocked(5));
        v[3].1 = Outcome::Error(2);
        assert!(failing(v).starts_with("probe.clipboard_ole_focus (the clipboard route check could not run"));
    }

    #[test]
    fn clipboard_context_must_be_our_station_desktop_job_and_ui_limits() {
        let ok = |i: &ProbeInfo| judge_clipboard_context(i, &expect());
        assert!(ok(&info()).is_ok());
        // extra UI limit bits are fine, missing ones are not
        assert!(ok(&ProbeInfo { ui_limits: Some(0x1FF), ..info() }).is_ok());
        assert!(ok(&ProbeInfo { ui_limits: Some(0xFB), ..info() }).unwrap_err().contains("job UI limits 0xFB"));
        assert!(ok(&ProbeInfo { station: Some("WinSta0".into()), ..info() }).unwrap_err().contains("station `WinSta0`"));
        assert!(ok(&ProbeInfo { desktop: Some("Default".into()), ..info() }).unwrap_err().contains("desktop `Default`"));
        assert!(ok(&ProbeInfo { in_job: Some(false), ..info() }).unwrap_err().contains("not in a job"));
        assert!(ok(&ProbeInfo { lpac: Some(false), ..info() }).unwrap_err().contains("not LPAC"));
        for gone in [
            ProbeInfo { station: None, ..info() },
            ProbeInfo { desktop: None, ..info() },
            ProbeInfo { in_job: None, ..info() },
            ProbeInfo { ui_limits: None, ..info() },
            ProbeInfo { lpac: None, ..info() },
        ] {
            assert!(ok(&gone).is_err(), "{gone:?}");
        }
        // the item fails when the context is wrong although the outcome itself is fine
        let bad = ProbeReport { items: all(Outcome::Blocked(5)), info: ProbeInfo { station: Some("WinSta0".into()), ..info() } };
        assert!(failure_summary(&judge_probe(&bad, &expect(), None)).starts_with("probe.clipboard (blocked:5; station `WinSta0`"));
    }

    #[test]
    fn force_fail_marks_exactly_one_item() {
        let r = judge_probe(&report(all(Outcome::Blocked(5))), &expect(), Some(ProbeItem::Clipboard));
        assert!(failure_summary(&r).starts_with("probe.clipboard (open;"), "{}", failure_summary(&r));
        assert_eq!(r.iter().filter(|i| !i.ok).count(), 1);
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
