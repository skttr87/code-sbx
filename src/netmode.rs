//! Network mode of a session (M012 Step 1A): which capability set the sandbox token carries.
//!
//! - [`NetMode::Product`]: the shipped token (`internetClient`). Used only when at least one connected network is
//!   Private or Domain AND NO connected network is Public: there Windows blocks the PC's own subnet for
//!   `internetClient`, while `privateNetworkClientServer` would open exactly that subnet (S39). With a Public
//!   network next to a Private one (cafe Wi-Fi + a VPN/Hyper-V adapter) the product token would expose the Public
//!   LAN fully, so any Public network gives Proxy.
//! - [`NetMode::Proxy`]: LPAC + `privateNetworkClientServer`, NO `internetClient`. Every direct non-loopback
//!   connect fails with 10013 on a Public network (S39, S43), so the only way out is the in-sandbox proxy and the
//!   host broker. Same-sandbox loopback keeps working.
//!
//! The category comes from `INetworkListManager` (no admin, S40). The proxy env and the broker run in BOTH modes.
//!
//! **Unknown or error defaults to [`NetMode::Proxy`]** ([`decide`]). Reasoning, by worst case for LAN exposure:
//! choosing Proxy when the truth is Private exposes only the own subnet to raw-socket programs (other private
//! ranges and the internet stay closed for direct connects); choosing Product when the truth is Public exposes the
//! whole LAN, every VPN-routed range and the internet to them. A network that cannot be read is therefore treated
//! as Public, so one unreadable network next to a Private one also gives Proxy.
//!
//! The mode is process-wide state read by `appcontainer::sandbox_capability_sids` on every spawn. One session runs
//! at a time (session lock), and `Session` resets it to Product when it ends.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Com::{CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows_sys::core::GUID;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetMode {
    /// The shipped token: LPAC + `internetClient`.
    Product,
    /// LPAC + `privateNetworkClientServer`, no `internetClient`: direct network access is closed, the broker is the way out.
    Proxy,
}

static MODE: AtomicU8 = AtomicU8::new(0);

/// The mode every sandbox spawn of this process uses right now.
pub fn current() -> NetMode {
    decode(MODE.load(Ordering::SeqCst))
}

pub fn set_current(m: NetMode) {
    MODE.store(encode(m), Ordering::SeqCst);
}

fn encode(m: NetMode) -> u8 {
    u8::from(m == NetMode::Proxy)
}

fn decode(v: u8) -> NetMode {
    if v == 1 { NetMode::Proxy } else { NetMode::Product }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    Public,
    Private,
    Domain,
    /// the category of this network could not be read
    Unknown,
}

/// `NLM_NETWORK_CATEGORY`: 0 Public, 1 Private, 2 DomainAuthenticated.
pub fn category_from_nlm(v: i32) -> Category {
    match v {
        0 => Category::Public,
        1 => Category::Private,
        2 => Category::Domain,
        _ => Category::Unknown,
    }
}

/// The token mode for what was found (`Err` = the list of connected networks could not be read at all) and a
/// one-line reason for the security log. See the module comment for why unknown means Proxy.
pub fn decide(found: Result<&[Category], &str>) -> (NetMode, String) {
    match found {
        Err(e) => (
            NetMode::Proxy,
            format!("network category not readable ({e}): treated as Public, broker token (its worst case is the own subnet, the product token's is every private range)"),
        ),
        Ok([]) => (NetMode::Proxy, "no connected network found: treated as Public, broker token".to_string()),
        Ok(c) => {
            // an unreadable network counts as Public
            let public = c.iter().filter(|x| matches!(x, Category::Public | Category::Unknown)).count();
            let unknown = c.iter().filter(|x| **x == Category::Unknown).count();
            let note = if unknown > 0 { format!(" ({unknown} not readable, treated as Public)") } else { String::new() };
            if public == c.len() {
                (NetMode::Proxy, format!("all {} connected network(s) are Public{note}: broker token (no internetClient)", c.len()))
            } else if public > 0 {
                (NetMode::Proxy, format!("{public} of {} connected network(s) are Public{note}: broker token (the product token would open the Public LAN)", c.len()))
            } else {
                (NetMode::Product, "a connected network is Private or Domain and none is Public: product token (internetClient), broker and proxy env on top".to_string())
            }
        }
    }
}

/// What a session does about the network layer. `None` = no broker, no proxy (host tests only, see [`TestNet`]).
pub fn plan() -> Option<(NetMode, String)> {
    #[cfg(test)]
    match *TEST_NET.lock().unwrap_or_else(|e| e.into_inner()) {
        TestNet::Off => return None,
        TestNet::Force(m) => return Some((m, "forced by a host test".to_string())),
        TestNet::Detect => {}
    }
    Some(match detect_categories() {
        Ok(c) => decide(Ok(&c)),
        Err(e) => decide(Err(&e)),
    })
}

/// Host tests: whether `Session::start` runs the network layer. The default in test builds is `Off`, so every
/// older host test keeps its behaviour; the network tests switch it on.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub enum TestNet {
    Off,
    /// the real category check, as in the product
    Detect,
    Force(NetMode),
}

#[cfg(test)]
static TEST_NET: std::sync::Mutex<TestNet> = std::sync::Mutex::new(TestNet::Off);

#[cfg(test)]
pub fn net_for_tests(t: TestNet) {
    *TEST_NET.lock().unwrap_or_else(|e| e.into_inner()) = t;
}

// ------------------------------------------------------------------ INetworkListManager (raw vtables)

const CLSID_NETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xDCB00C01_570F_4A9B_8D69_199FDBA5723B);
const IID_INETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xDCB00000_570F_4A9B_8D69_199FDBA5723B);
/// `NLM_ENUM_NETWORK_CONNECTED`
const ENUM_CONNECTED: i32 = 1;
/// vtable slots (IUnknown 0-2, IDispatch 3-6, then the interface's own methods)
const SLOT_RELEASE: usize = 2;
const SLOT_GET_NETWORKS: usize = 7; // INetworkListManager::GetNetworks
const SLOT_ENUM_NEXT: usize = 8; // IEnumNetworks::Next
const SLOT_GET_CATEGORY: usize = 18; // INetwork::GetCategory
const MAX_NETWORKS: usize = 64;

/// The categories of all connected networks (a COM call on a fresh MTA thread; no admin needed).
pub fn detect_categories() -> Result<Vec<Category>, String> {
    std::thread::Builder::new()
        .name("net-category".into())
        .spawn(|| {
            // SAFETY: COM is initialised on this thread before use and released after; every interface pointer is
            // released exactly once inside `query`.
            unsafe {
                let hr = CoInitializeEx(null(), COINIT_MULTITHREADED as u32);
                let r = query();
                if hr >= 0 {
                    CoUninitialize();
                }
                r
            }
        })
        .map_err(|e| format!("thread: {e}"))?
        .join()
        .map_err(|_| "category thread panicked".to_string())?
}

unsafe fn method(obj: *mut c_void, slot: usize) -> *const c_void {
    unsafe { *(*obj.cast::<*const *const c_void>()).add(slot) }
}

unsafe fn release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 = unsafe { std::mem::transmute(method(obj, SLOT_RELEASE)) };
        unsafe { f(obj) };
    }
}

unsafe fn query() -> Result<Vec<Category>, String> {
    let mut mgr: *mut c_void = null_mut();
    let hr = unsafe { CoCreateInstance(&CLSID_NETWORK_LIST_MANAGER, null_mut(), CLSCTX_ALL, &IID_INETWORK_LIST_MANAGER, &raw mut mgr) };
    if hr < 0 || mgr.is_null() {
        return Err(format!("CoCreateInstance(NetworkListManager) 0x{:08X}", hr as u32));
    }
    let mut en: *mut c_void = null_mut();
    let get_networks: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 = unsafe { std::mem::transmute(method(mgr, SLOT_GET_NETWORKS)) };
    let hr = unsafe { get_networks(mgr, ENUM_CONNECTED, &raw mut en) };
    if hr < 0 || en.is_null() {
        unsafe { release(mgr) };
        return Err(format!("GetNetworks 0x{:08X}", hr as u32));
    }
    let next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> i32 = unsafe { std::mem::transmute(method(en, SLOT_ENUM_NEXT)) };
    let mut out = Vec::new();
    while out.len() < MAX_NETWORKS {
        let (mut net, mut got): (*mut c_void, u32) = (null_mut(), 0);
        let hr = unsafe { next(en, 1, &raw mut net, &raw mut got) };
        if hr < 0 {
            // the enumeration broke: what is left is unknown
            out.push(Category::Unknown);
            break;
        }
        if hr != 0 || got != 1 || net.is_null() {
            break; // S_FALSE: no more networks
        }
        let get_category: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 = unsafe { std::mem::transmute(method(net, SLOT_GET_CATEGORY)) };
        let mut cat = -1i32;
        let hr = unsafe { get_category(net, &raw mut cat) };
        out.push(if hr >= 0 { category_from_nlm(cat) } else { Category::Unknown });
        unsafe { release(net) };
    }
    unsafe {
        release(en);
        release(mgr);
    }
    Ok(out)
}

// ------------------------------------------------------------------ Public network appearing during a Product session

/// True only when the read worked and a connected network is exactly Public. Unknown, an empty list and a read
/// error happen briefly while switching networks and are not a warning.
pub fn public_appeared(found: &Result<Vec<Category>, String>) -> bool {
    found.as_ref().is_ok_and(|v| v.contains(&Category::Public))
}

const PUBLIC_POLL: Duration = Duration::from_secs(15);
const PUBLIC_BANNER_GAP: Duration = Duration::from_secs(600);

const PUBLIC_LOG_TEXT: &str = "network: a Public network is now connected; this session keeps the product token (internetClient) chosen at launch; restart code-sbx to switch to the broker token";
const PUBLIC_BANNER_TEXT: &str = "A Public network is now connected. code-sbx chose its network mode when it started (on a Private or company network), so programs inside can still reach this network directly. Restart code-sbx to use the safer Public mode.";

/// Edge, re-arm and rate-limit logic of the warning (pure; the clock is passed in).
pub struct PublicWarn {
    armed: bool,
    last: Option<Instant>,
}

impl PublicWarn {
    pub fn new() -> Self {
        Self { armed: true, last: None }
    }

    /// Feed one poll; true = warn now (log line and banner). Warns on a false->true edge, re-arms when Public is
    /// gone, and shows at most one banner per 10 minutes.
    pub fn on_poll(&mut self, public: bool, now: Instant) -> bool {
        if !public {
            self.armed = true;
            return false;
        }
        if !self.armed {
            return false;
        }
        self.armed = false;
        if self.last.is_some_and(|t| now.duration_since(t) < PUBLIC_BANNER_GAP) {
            return false;
        }
        self.last = Some(now);
        true
    }
}

impl Default for PublicWarn {
    fn default() -> Self {
        Self::new()
    }
}

/// The polling thread; stopped (and joined) by `stop` or on drop.
pub struct PublicWatch {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Poll the network categories every 15 s and warn once when a Public network appears (warning only; the token
/// of the session does not change). `detect_categories` initialises COM on its own thread.
pub fn start_public_watch(log: Arc<crate::netutil::NetLog>, notice: Option<crate::warn::NoticeFn>) -> PublicWatch {
    let (tx, rx) = mpsc::channel::<()>();
    let thread = std::thread::Builder::new()
        .name("code-sbx-public-watch".into())
        .spawn(move || {
            // armed from the start: the product token means no Public network was connected at launch, so one
            // found now appeared after the launch decision
            let mut warn = PublicWarn::new();
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(PUBLIC_POLL) {
                if warn.on_poll(public_appeared(&detect_categories()), Instant::now()) {
                    log.log(&format!("{} {PUBLIC_LOG_TEXT}", crate::netutil::local_stamp()));
                    if let Some(n) = &notice {
                        n(PUBLIC_BANNER_TEXT);
                    }
                }
            }
        })
        .ok();
    PublicWatch { stop: Some(tx), thread }
}

impl PublicWatch {
    pub fn stop(&mut self) {
        self.stop = None; // dropping the sender wakes the thread at once
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PublicWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Category::{Domain, Private, Public, Unknown};

    #[test]
    fn public_appeared_cases() {
        assert!(!public_appeared(&Ok(vec![Private])));
        assert!(public_appeared(&Ok(vec![Private, Public])));
        assert!(!public_appeared(&Ok(vec![Unknown])));
        assert!(!public_appeared(&Ok(vec![])));
        assert!(!public_appeared(&Err("x".into())));
    }

    #[test]
    fn public_warn_edge_rearm_and_rate_limit() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut w = PublicWarn::new();
        assert!(!w.on_poll(false, t0));
        assert!(w.on_poll(true, t0 + s(15)), "edge warns");
        assert!(!w.on_poll(true, t0 + s(30)), "still public: no repeat");
        assert!(!w.on_poll(false, t0 + s(45)));
        assert!(!w.on_poll(true, t0 + s(60)), "re-armed, but within 10 minutes");
        assert!(!w.on_poll(false, t0 + s(75)));
        assert!(w.on_poll(true, t0 + s(15 + 600)), "10 minutes after the last banner");
    }

    #[test]
    fn the_token_follows_the_category_table() {
        let mode = |c: &[Category]| decide(Ok(c)).0;
        // all Public -> broker token
        assert_eq!(mode(&[Public]), NetMode::Proxy);
        assert_eq!(mode(&[Public, Public]), NetMode::Proxy);
        // Private or Domain and no Public -> product token
        assert_eq!(mode(&[Private]), NetMode::Product);
        assert_eq!(mode(&[Domain]), NetMode::Product);
        assert_eq!(mode(&[Private, Domain]), NetMode::Product);
        // any Public network -> broker token (the product token would open the Public LAN)
        assert_eq!(mode(&[Public, Private]), NetMode::Proxy);
        assert_eq!(mode(&[Domain, Public]), NetMode::Proxy);
        assert_eq!(mode(&[Private, Public, Domain]), NetMode::Proxy);
        // an unreadable network counts as Public
        assert_eq!(mode(&[Unknown, Private]), NetMode::Proxy);
        assert_eq!(mode(&[Private, Unknown]), NetMode::Proxy);
        let why = |c: &[Category]| decide(Ok(c)).1;
        assert!(why(&[Public, Private]).contains("1 of 2") && why(&[Public, Private]).contains("Public"));
        assert!(why(&[Private]).contains("none is Public"));
    }

    #[test]
    fn unknown_and_error_choose_the_broker_token() {
        assert_eq!(decide(Ok(&[Unknown])).0, NetMode::Proxy);
        assert_eq!(decide(Ok(&[Public, Unknown])).0, NetMode::Proxy);
        assert_eq!(decide(Ok(&[])).0, NetMode::Proxy);
        let (m, why) = decide(Err("0x80004005"));
        assert_eq!(m, NetMode::Proxy);
        assert!(why.contains("0x80004005") && why.contains("Public"), "{why}");
    }

    #[test]
    fn nlm_category_values() {
        assert_eq!(category_from_nlm(0), Public);
        assert_eq!(category_from_nlm(1), Private);
        assert_eq!(category_from_nlm(2), Domain);
        assert_eq!(category_from_nlm(3), Unknown);
        assert_eq!(category_from_nlm(-1), Unknown);
    }

    #[test]
    fn the_mode_encoding_round_trips() {
        for m in [NetMode::Proxy, NetMode::Product] {
            assert_eq!(decode(encode(m)), m);
        }
        assert_eq!(decode(0), NetMode::Product);
        assert_eq!(decode(7), NetMode::Product);
    }

    /// The category query works on this PC without admin (reads only, nothing is changed).
    #[test]
    #[ignore = "host: INetworkListManager"]
    fn host_category_query_reads_the_connected_networks() {
        let c = detect_categories().expect("category query");
        println!("connected network categories: {c:?} -> {:?}", decide(Ok(&c)));
        assert!(c.len() <= MAX_NETWORKS);
    }
}
