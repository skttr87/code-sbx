//! Host network broker (M012 Step 1A). The sandbox has no direct way out (Proxy mode) or only a filtered one
//! (Product mode); its in-sandbox proxy (`netproxy.rs`) forwards every request over a named pipe to this broker,
//! which resolves the name on the HOST, checks every resolved address and only then connects.
//!
//! Pipe protocol (one request per pipe connection): the client sends `kind u8 ('C' CONNECT | 'H' plain HTTP)`,
//! `len u16 LE`, `host:port` (an authority; `len` <= [`proto::MAX_AUTHORITY`]). The broker answers one byte
//! ([`proto::ANS_OK`], [`proto::ANS_REFUSED`] for a refused destination, [`proto::ANS_ERROR`]) and, after `O`,
//! pumps raw bytes both ways until either side ends or the connection is idle for [`IDLE`].
//!
//! Guards: the pipe DACL grants the AppContainer SID only [`AC_MASK`] (read/write data and attributes, no
//! FILE_CREATE_PIPE_INSTANCE) plus the user; the client PID must be a live process of the session job; a destination
//! is refused unless EVERY address it resolves to is public ([`vet`]); the number of concurrent connections is
//! bounded. Nothing is logged here: decisions go to an optional observer ([`Event`]) that a later step (1B,
//! diagnose-only logging) attaches. Without an observer a normal run records no network activity anywhere.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

use crate::netutil::{Pipe, ReadRes, pump_tcp_pipe};
use crate::to_wide;
use crate::tunnel::{LocalAddrs, LocalNet, ip_not_public, parse_authority};

/// Wire constants shared with the in-sandbox proxy.
pub mod proto {
    pub const KIND_CONNECT: u8 = b'C';
    pub const KIND_HTTP: u8 = b'H';
    pub const ANS_OK: u8 = b'O';
    pub const ANS_REFUSED: u8 = b'R';
    pub const ANS_ERROR: u8 = b'E';
    pub const MAX_AUTHORITY: usize = 300;

    /// The request frame for `authority` (`host:port`); `None` when it is empty or longer than [`MAX_AUTHORITY`].
    pub fn frame(kind: u8, authority: &str) -> Option<Vec<u8>> {
        if authority.is_empty() || authority.len() > MAX_AUTHORITY {
            return None;
        }
        let mut f = vec![kind];
        f.extend_from_slice(&(authority.len() as u16).to_le_bytes());
        f.extend_from_slice(authority.as_bytes());
        Some(f)
    }

    /// Kind and length of a frame head; `None` for an unknown kind or a bad length.
    pub fn parse_head(h: [u8; 3]) -> Option<(u8, usize)> {
        let len = u16::from_le_bytes([h[1], h[2]]) as usize;
        ((h[0] == KIND_CONNECT || h[0] == KIND_HTTP) && (1..=MAX_AUTHORITY).contains(&len)).then_some((h[0], len))
    }
}

/// Sandbox rights on the pipe: SYNCHRONIZE | READ_CONTROL | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES.
/// Measured sufficient for the proxy (S40); libuv-based clients need more and are not supported (the proxy is ours).
pub const AC_MASK: u32 = 0x0012_0083;
/// The user (the host process itself, host tests): read/write data and attributes, create instance.
pub const USER_MASK: u32 = 0x0012_019F;
/// A connection without a byte in either direction this long is closed (like the window tunnel).
pub const IDLE: Duration = Duration::from_secs(3600);
const FRAME_WAIT: Duration = Duration::from_secs(3);
const CONNECT_EACH: Duration = Duration::from_secs(10);
const CONNECT_TOTAL: Duration = Duration::from_secs(25);
/// Concurrent served connections (a pipe has at most 255 instances).
pub const MAX_ACTIVE: usize = 160;

/// What the broker decided; the hook for the diagnose-only log of step 1B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Allow { kind: u8, host: String, port: u16 },
    Refuse { kind: u8, host: String, port: u16, reason: Refusal },
    Error { kind: u8, host: String, port: u16, reason: String },
    /// the pipe client was not a process of the session job (nothing was read from it)
    Dropped { pid: u32 },
    BadFrame,
    /// more than [`MAX_ACTIVE`] connections
    Busy,
}

pub type Observer = Arc<dyn Fn(&Event) + Send + Sync>;
pub type Resolver = Box<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Why a destination was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// at least one resolved address is private, special or one of the host's own
    Address(IpAddr),
    /// the name resolved to nothing
    NoAddress,
}

/// One line of the diagnose-only broker log (without the time): the decision and `host:port`, the reason for a
/// refusal or an error. Never the resolved address, a path, a header or a body.
pub fn event_line(e: &Event) -> String {
    match e {
        Event::Allow { host, port, .. } => format!("ALLOW {host}:{port}"),
        Event::Refuse { host, port, reason, .. } => {
            let why = match reason {
                Refusal::Address(_) => "the name resolves to a private, local or special address",
                Refusal::NoAddress => "the name resolves to no address",
            };
            format!("REFUSE {host}:{port} {why}")
        }
        Event::Error { host, port, reason, .. } => {
            let r: String = reason.chars().filter(|c| !c.is_control()).take(100).collect();
            format!("ERROR {host}:{port} {r}")
        }
        Event::Dropped { pid } => format!("DROPPED client pid {pid} is not a process of the session"),
        Event::BadFrame => "BADFRAME the request frame was not valid".to_string(),
        Event::Busy => format!("BUSY more than {MAX_ACTIVE} connections"),
    }
}

/// An address the broker may connect to: not private/loopback/link-local/CGNAT/multicast/reserved/unspecified/
/// broadcast (IPv4 and IPv6, mapped and embedded IPv4 forms included, see `tunnel::ip_not_public`) and not one of
/// inside an on-link network of the host's own interfaces (the own addresses included) in any spelling.
pub fn allowed(ip: IpAddr, local: &[LocalNet]) -> bool {
    !ip_not_public(ip) && !local.iter().any(|l| l.contains(ip))
}

/// The addresses to connect to, or the refusal. EVERY resolved address must be allowed: a name that also points
/// at a private or own address is refused as a whole (no "use the public one" fallback).
pub fn vet(addrs: Vec<SocketAddr>, local: &[LocalNet]) -> Result<Vec<SocketAddr>, Refusal> {
    if addrs.is_empty() {
        return Err(Refusal::NoAddress);
    }
    if let Some(bad) = addrs.iter().find(|a| !allowed(a.ip(), local)) {
        return Err(Refusal::Address(bad.ip()));
    }
    Ok(addrs)
}

fn system_resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let h = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(host);
    Ok((h, port).to_socket_addrs()?.collect())
}

#[derive(Default)]
pub struct Stats {
    pub accepted: AtomicU64,
    pub allowed: AtomicU64,
    pub refused: AtomicU64,
    pub errors: AtomicU64,
    pub dropped: AtomicU64,
    /// outbound TCP connects the broker started (a refused destination never counts)
    pub outbound_attempts: AtomicU64,
}

impl Stats {
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::SeqCst)
    }
}

pub struct BrokerParams {
    pub pipe_name: String,
    pub ac_sid: String,
    pub user_sid: String,
    /// whether a pipe client PID is a live process of the session job
    pub pid_ok: Box<dyn Fn(u32) -> bool + Send + Sync>,
    /// `None` = the system resolver (tests inject their own)
    pub resolver: Option<Resolver>,
    /// `None` = the host's adapters
    pub local: Option<LocalAddrs>,
    pub observer: Option<Observer>,
}

struct Ctx {
    pid_ok: Box<dyn Fn(u32) -> bool + Send + Sync>,
    resolver: Resolver,
    local: LocalAddrs,
    observer: Option<Observer>,
    stats: Arc<Stats>,
    stop: AtomicBool,
    pending: Mutex<Option<Arc<Pipe>>>,
    active: Mutex<HashMap<u64, Arc<Pipe>>>,
}

impl Ctx {
    fn emit(&self, e: Event) {
        if let Some(o) = &self.observer {
            o(&e);
        }
    }
}

struct SecDesc(*mut std::ffi::c_void);
// SAFETY: a LocalAlloc'd self-contained security descriptor, only read after creation
unsafe impl Send for SecDesc {}
unsafe impl Sync for SecDesc {}
impl Drop for SecDesc {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn make_instance(path: &[u16], first: bool, sd: &SecDesc) -> Result<Pipe, u32> {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: `path` is NUL-terminated, `sa` outlives the call
    let h = unsafe {
        CreateNamedPipeW(path.as_ptr(), mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 255, 65536, 65536, 0, &sa)
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: a fresh overlapped pipe handle that nothing else owns
    unsafe { Pipe::from_raw(h) }.map_err(|e| e.raw_os_error().unwrap_or(0) as u32)
}

fn read_exact(p: &Pipe, n: usize, within: Duration) -> Option<Vec<u8>> {
    let end = Instant::now() + within;
    let mut out = Vec::with_capacity(n);
    let mut tmp = [0u8; 512];
    while out.len() < n {
        let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        let want = (n - out.len()).min(tmp.len());
        match p.read(&mut tmp[..want], Some(left)) {
            ReadRes::Data(k) => out.extend_from_slice(&tmp[..k]),
            ReadRes::Timeout | ReadRes::Eof => return None,
        }
    }
    Some(out)
}

fn answer(pipe: &Pipe, a: u8) {
    let _ = pipe.write_all(&[a]);
    pipe.flush();
}

/// Resolve, vet and connect. `Err(Ok(refusal))` = refused, `Err(Err(text))` = a failure that is not a refusal.
fn open_destination(ctx: &Ctx, host: &str, port: u16) -> Result<TcpStream, Result<Refusal, String>> {
    let all = (ctx.resolver)(host, port).map_err(|e| Err(format!("resolve: {e}")))?;
    let addrs = vet(all, &ctx.local.get()).map_err(Ok)?;
    let t0 = Instant::now();
    let mut last = "no address".to_string();
    for a in addrs {
        if t0.elapsed() >= CONNECT_TOTAL {
            break;
        }
        ctx.stats.outbound_attempts.fetch_add(1, Ordering::SeqCst);
        match TcpStream::connect_timeout(&a, CONNECT_EACH) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect: {e}"),
        }
    }
    Err(Err(last))
}

fn serve(pipe: &Pipe, ctx: &Ctx) {
    let mut pid = 0u32;
    // SAFETY: a valid server-side pipe handle and an out pointer
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.raw(), &raw mut pid) } != 0 && (ctx.pid_ok)(pid);
    if !ok {
        ctx.stats.dropped.fetch_add(1, Ordering::SeqCst);
        ctx.emit(Event::Dropped { pid });
        return; // nothing is read from, or answered to, a process outside the job
    }
    let bad = || ctx.emit(Event::BadFrame);
    let Some(h) = read_exact(pipe, 3, FRAME_WAIT) else { return bad() };
    let Some((kind, len)) = proto::parse_head([h[0], h[1], h[2]]) else { return bad() };
    let Some(b) = read_exact(pipe, len, FRAME_WAIT) else { return bad() };
    let Ok(authority) = String::from_utf8(b) else { return bad() };
    let (host, port) = match parse_authority(&authority, None) {
        Ok(v) => v,
        Err(_) => {
            // not a valid authority: no resolution, no connection
            ctx.stats.refused.fetch_add(1, Ordering::SeqCst);
            ctx.emit(Event::BadFrame);
            return answer(pipe, proto::ANS_REFUSED);
        }
    };
    match open_destination(ctx, &host, port) {
        Ok(tcp) => {
            ctx.stats.allowed.fetch_add(1, Ordering::SeqCst);
            ctx.emit(Event::Allow { kind, host, port });
            if pipe.write_all(&[proto::ANS_OK]).is_err() {
                return;
            }
            let _ = pump_tcp_pipe(&tcp, pipe, Some(IDLE));
            pipe.flush();
        }
        Err(Ok(reason)) => {
            ctx.stats.refused.fetch_add(1, Ordering::SeqCst);
            ctx.emit(Event::Refuse { kind, host, port, reason });
            answer(pipe, proto::ANS_REFUSED);
        }
        Err(Err(reason)) => {
            ctx.stats.errors.fetch_add(1, Ordering::SeqCst);
            ctx.emit(Event::Error { kind, host, port, reason });
            answer(pipe, proto::ANS_ERROR);
        }
    }
}

pub struct Broker {
    ctx: Arc<Ctx>,
    thread: Option<JoinHandle<()>>,
    pub pipe_path: String,
}

impl Broker {
    pub fn start(p: BrokerParams) -> Result<Broker, String> {
        let w = to_wide(&format!("D:P(A;;0x{AC_MASK:X};;;{})(A;;0x{USER_MASK:X};;;{})", p.ac_sid, p.user_sid));
        let mut raw = null_mut();
        // SAFETY: `w` is NUL-terminated; `raw` receives a LocalAlloc'd descriptor that `SecDesc` frees
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut raw, null_mut()) } == 0 {
            return Err(format!("pipe security descriptor error {}", unsafe { GetLastError() }));
        }
        let sd = SecDesc(raw);
        let pipe_path = format!(r"\\.\pipe\{}", p.pipe_name);
        let path = to_wide(&pipe_path);
        let first = make_instance(&path, true, &sd).map_err(|e| format!("first pipe instance error {e}"))?;
        let ctx = Arc::new(Ctx {
            pid_ok: p.pid_ok,
            resolver: p.resolver.unwrap_or_else(|| Box::new(system_resolve)),
            local: p.local.unwrap_or_else(LocalAddrs::system),
            observer: p.observer,
            stats: Arc::new(Stats::default()),
            stop: AtomicBool::new(false),
            pending: Mutex::new(None),
            active: Mutex::new(HashMap::new()),
        });
        let c2 = ctx.clone();
        let thread = std::thread::Builder::new()
            .name("net-broker".into())
            .spawn(move || accept_loop(&c2, &path, &sd, first))
            .map_err(|e| format!("broker thread: {e}"))?;
        Ok(Broker { ctx, thread: Some(thread), pipe_path })
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.ctx.stats.clone()
    }

    /// Stop accepting, end every served connection and wait (up to 3 s) for them. Idempotent.
    pub fn stop(&mut self) {
        self.ctx.stop.store(true, Ordering::SeqCst);
        if let Some(p) = self.ctx.pending.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            p.cancel();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let live: Vec<Arc<Pipe>> = self.ctx.active.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
            if live.is_empty() || Instant::now() >= until {
                break;
            }
            for p in &live {
                p.cancel();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(ctx: &Arc<Ctx>, path: &[u16], sd: &SecDesc, first: Pipe) {
    let mut first = Some(first);
    let mut next_id = 0u64;
    while !ctx.stop.load(Ordering::SeqCst) {
        let inst = match first.take() {
            Some(p) => p,
            None => match make_instance(path, false, sd) {
                Ok(p) => p,
                Err(_) => {
                    // all instances busy (or a transient failure): wait for a connection to end
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            },
        };
        let inst = Arc::new(inst);
        *ctx.pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(inst.clone());
        let connected = !ctx.stop.load(Ordering::SeqCst) && inst.connect_cancellable(Duration::from_millis(500));
        *ctx.pending.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if !connected {
            continue;
        }
        ctx.stats.accepted.fetch_add(1, Ordering::SeqCst);
        next_id += 1;
        let id = next_id;
        let busy = {
            let mut a = ctx.active.lock().unwrap_or_else(|e| e.into_inner());
            let busy = a.len() >= MAX_ACTIVE;
            a.insert(id, inst.clone());
            busy
        };
        let c = ctx.clone();
        let spawned = std::thread::Builder::new().name("net-broker-conn".into()).spawn(move || {
            if busy {
                c.emit(Event::Busy);
                answer(&inst, proto::ANS_ERROR);
            } else {
                serve(&inst, &c);
            }
            c.active.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        });
        if spawned.is_err() {
            ctx.active.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_lines_hold_the_decision_and_host_port_only() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let a = event_line(&Event::Allow { kind: b'C', host: "example.com".into(), port: 443 });
        assert_eq!(a, "ALLOW example.com:443");
        let r = event_line(&Event::Refuse { kind: b'C', host: "intranet.example".into(), port: 80, reason: Refusal::Address(ip) });
        assert!(r.starts_with("REFUSE intranet.example:80 ") && r.contains("private") && !r.contains("10.1.2.3"), "{r}");
        let n = event_line(&Event::Refuse { kind: b'H', host: "nx.invalid".into(), port: 80, reason: Refusal::NoAddress });
        assert!(n.starts_with("REFUSE nx.invalid:80 ") && n.contains("no address"), "{n}");
        let e = event_line(&Event::Error { kind: b'C', host: "example.com".into(), port: 443, reason: format!("timed out\r\n{}", "x".repeat(300)) });
        assert!(e.starts_with("ERROR example.com:443 timed out") && !e.contains('\n') && e.len() < 150, "{e}");
        assert!(event_line(&Event::Dropped { pid: 42 }).starts_with("DROPPED ") && event_line(&Event::Dropped { pid: 42 }).contains("42"));
        assert!(event_line(&Event::BadFrame).starts_with("BADFRAME"));
        assert!(event_line(&Event::Busy).starts_with("BUSY"));
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// (address, allowed). The table behind the broker's destination filter: every special-purpose class for IPv4
    /// and IPv6, mapped/embedded forms, and the neighbours that must stay reachable.
    const TABLE: &[(&str, bool)] = &[
        // IPv4 refused: private, loopback, link-local, CGNAT, multicast, unspecified, broadcast, reserved
        ("10.0.0.1", false), ("10.255.255.255", false), ("172.16.0.1", false), ("172.31.255.255", false),
        ("192.168.0.1", false), ("192.168.255.254", false), ("127.0.0.1", false), ("127.1.2.3", false),
        ("169.254.0.1", false), ("169.254.169.254", false), ("100.64.0.1", false), ("100.127.255.255", false),
        ("224.0.0.1", false), ("239.255.255.250", false), ("0.0.0.0", false), ("0.1.2.3", false),
        ("255.255.255.255", false), ("240.0.0.1", false), ("198.18.0.1", false), ("192.0.0.9", false),
        // IPv4 allowed: public, and the neighbours of the private ranges
        ("93.184.216.34", true), ("1.1.1.1", true), ("8.8.8.8", true), ("172.15.255.255", true), ("172.32.0.1", true),
        ("100.63.255.255", true), ("100.128.0.1", true), ("169.253.1.1", true), ("11.0.0.1", true), ("192.169.0.1", true),
        // IPv6 refused: loopback, unspecified, unique-local fc00::/7, link-local fe80::/10, multicast, site-local
        ("::1", false), ("::", false), ("fc00::1", false), ("fd12:3456:789a::1", false), ("fdff::1", false),
        ("fe80::1", false), ("febf::1", false), ("ff02::1", false), ("ff05::2", false), ("fec0::1", false),
        // IPv6 refused: IPv4-mapped, IPv4-compatible and NAT64 forms of refused IPv4 addresses
        ("::ffff:10.0.0.1", false), ("::ffff:127.0.0.1", false), ("::ffff:192.168.1.1", false), ("::ffff:169.254.1.1", false),
        ("::ffff:100.64.0.1", false), ("::ffff:0.0.0.0", false), ("::ffff:255.255.255.255", false), ("::10.0.0.1", false),
        ("64:ff9b::a00:1", false),
        // IPv6 allowed
        ("2606:4700:4700::1111", true), ("2001:4860:4860::8888", true), ("2a00:1450:4001::1", true), ("::ffff:93.184.216.34", true),
        ("64:ff9b::5db8:d822", true),
    ];

    #[test]
    fn the_destination_filter_table() {
        for (s, want) in TABLE {
            assert_eq!(allowed(ip(s), &[]), *want, "{s}");
        }
    }

    #[test]
    fn the_hosts_own_addresses_are_refused_in_every_spelling() {
        let local = [LocalNet::from(ip("203.0.113.7")), LocalNet::from(ip("2606:4700:abcd::5")), LocalNet::from(ip("::ffff:198.51.100.9"))];
        for s in ["203.0.113.7", "::ffff:203.0.113.7", "2606:4700:abcd::5", "198.51.100.9", "::ffff:198.51.100.9"] {
            assert!(!allowed(ip(s), &local), "{s} is the host's own address");
        }
        for s in ["203.0.113.8", "2606:4700:abcd::6", "93.184.216.34"] {
            assert!(allowed(ip(s), &local), "{s}");
        }
    }

    #[test]
    fn every_resolved_address_is_checked_and_one_bad_address_refuses_the_name() {
        let local = [LocalNet::from(ip("203.0.113.7"))];
        let good = vec![a("93.184.216.34:443"), a("[2606:4700:4700::1111]:443")];
        assert_eq!(vet(good.clone(), &local), Ok(good));
        assert_eq!(vet(vec![], &local), Err(Refusal::NoAddress));
        // public first, private last (and the reverse): refused as a whole, naming the offending address
        assert_eq!(vet(vec![a("93.184.216.34:443"), a("10.0.0.5:443")], &local), Err(Refusal::Address(ip("10.0.0.5"))));
        assert_eq!(vet(vec![a("192.168.1.1:443"), a("93.184.216.34:443")], &local), Err(Refusal::Address(ip("192.168.1.1"))));
        assert_eq!(vet(vec![a("93.184.216.34:443"), a("[fd00::9]:443")], &local), Err(Refusal::Address(ip("fd00::9"))));
        assert_eq!(vet(vec![a("93.184.216.34:443"), a("203.0.113.7:443")], &local), Err(Refusal::Address(ip("203.0.113.7"))));
        assert_eq!(vet(vec![a("[::ffff:127.0.0.1]:443")], &local), Err(Refusal::Address(ip("::ffff:127.0.0.1"))));
    }

    #[test]
    fn an_address_in_an_on_link_prefix_refuses_the_name() {
        let n = |s: &str, prefix: u8| LocalNet { addr: ip(s), prefix };
        let v6 = [n("2606:4700:1:2::10", 64)];
        assert_eq!(vet(vec![a("[2606:4700:1:2::99]:443")], &v6), Err(Refusal::Address(ip("2606:4700:1:2::99"))));
        assert!(vet(vec![a("[2606:4700:1:3::99]:443")], &v6).is_ok());
        let v4 = [n("203.0.113.5", 24)];
        assert_eq!(vet(vec![a("203.0.113.77:443")], &v4), Err(Refusal::Address(ip("203.0.113.77"))));
        assert!(vet(vec![a("198.51.100.7:443")], &v4).is_ok());
    }

    #[test]
    fn frames_round_trip_and_bad_heads_are_refused() {
        let f = proto::frame(proto::KIND_CONNECT, "example.com:443").unwrap();
        assert_eq!(f[0], b'C');
        assert_eq!(proto::parse_head([f[0], f[1], f[2]]), Some((b'C', 15)));
        assert_eq!(&f[3..], b"example.com:443");
        assert_eq!(proto::parse_head([b'H', 1, 0]), Some((b'H', 1)));
        for bad in [[b'X', 5, 0], [b'C', 0, 0], [b'C', 0x2D, 0x01], [b'C', 0xFF, 0xFF], [0, 5, 0]] {
            assert_eq!(proto::parse_head(bad), None, "{bad:?}");
        }
        assert!(proto::frame(b'C', "").is_none());
        assert!(proto::frame(b'C', &"a".repeat(301)).is_none());
        assert!(proto::frame(b'C', &"a".repeat(300)).is_some());
    }

    // ---- the pipe server itself, without a sandbox: a host-side client of the same user

    fn user_sid() -> String {
        crate::acl::current_user_sid().unwrap().to_string_sid().unwrap()
    }

    fn start(resolver: Resolver, pid_ok: bool, events: Arc<Mutex<Vec<Event>>>) -> Broker {
        let name = format!("codesbx-nettest-{}", crate::ide_server::random_hex(8).unwrap());
        let obs: Observer = Arc::new(move |e: &Event| events.lock().unwrap().push(e.clone()));
        Broker::start(BrokerParams {
            pipe_name: name,
            // the AC SID is irrelevant for a same-user host client; any well-formed SID
            ac_sid: "S-1-15-2-1-1-1-1-1-1-1".into(),
            user_sid: user_sid(),
            pid_ok: Box::new(move |_| pid_ok),
            resolver: Some(resolver),
            local: Some(LocalAddrs::with_source(Box::new(Vec::new))),
            observer: Some(obs),
        })
        .expect("broker")
    }

    fn ask(b: &Broker, authority: &str) -> u8 {
        let p = Pipe::open(&b.pipe_path).expect("open the broker pipe");
        p.write_all(&proto::frame(proto::KIND_CONNECT, authority).unwrap()).unwrap();
        let mut a = [0u8; 1];
        match p.read(&mut a, Some(Duration::from_secs(10))) {
            ReadRes::Data(_) => a[0],
            _ => b'?',
        }
    }

    #[test]
    fn private_literals_and_names_are_refused_with_no_outbound_connect() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let resolver: Resolver = Box::new(|h, p| match h {
            "lan.example" => Ok(vec![a(&format!("192.168.1.10:{p}"))]),
            "mixed.example" => Ok(vec![a(&format!("93.184.216.34:{p}")), a(&format!("10.1.1.1:{p}"))]),
            "gone.example" => Ok(vec![]),
            other => Ok(vec![SocketAddr::new(other.trim_matches(['[', ']']).parse().unwrap_or(ip("10.9.9.9")), p)]),
        });
        let mut b = start(resolver, true, events.clone());
        for t in ["10.0.0.1:443", "127.0.0.1:80", "[::1]:80", "169.254.169.254:80", "[::ffff:10.0.0.1]:443", "100.64.0.1:443", "0.0.0.0:80", "lan.example:80", "mixed.example:443", "gone.example:80"] {
            assert_eq!(ask(&b, t), proto::ANS_REFUSED, "{t}");
        }
        // an invalid authority is refused before any resolution
        assert_eq!(ask(&b, "user@host:80"), proto::ANS_REFUSED);
        let s = b.stats();
        assert_eq!(Stats::get(&s.outbound_attempts), 0, "a refused destination must not open an outbound socket");
        assert_eq!(Stats::get(&s.refused), 11);
        assert_eq!(Stats::get(&s.allowed), 0);
        b.stop();
        let ev = events.lock().unwrap();
        assert!(ev.iter().any(|e| matches!(e, Event::Refuse { host, port: 443, reason: Refusal::Address(_), .. } if host == "mixed.example")));
    }

    #[test]
    fn a_name_that_resolves_to_a_live_loopback_listener_never_reaches_it() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let events = Arc::new(Mutex::new(Vec::new()));
        let resolver: Resolver = Box::new(move |_, _| Ok(vec![SocketAddr::new(ip("127.0.0.1"), port)]));
        let mut b = start(resolver, true, events);
        assert_eq!(ask(&b, "rebind.example:80"), proto::ANS_REFUSED);
        l.set_nonblocking(true).unwrap();
        assert!(l.accept().is_err(), "nothing may reach a loopback listener");
        assert_eq!(Stats::get(&b.stats().outbound_attempts), 0);
        b.stop();
    }

    #[test]
    fn a_client_outside_the_job_is_dropped_without_an_answer() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut b = start(Box::new(|_, p| Ok(vec![a(&format!("93.184.216.34:{p}"))])), false, events.clone());
        assert_eq!(ask(&b, "example.com:443"), b'?', "no answer for a process outside the job");
        let s = b.stats();
        assert_eq!(Stats::get(&s.dropped), 1);
        assert_eq!(Stats::get(&s.outbound_attempts), 0);
        b.stop();
        assert!(matches!(events.lock().unwrap()[0], Event::Dropped { .. }));
    }

    #[test]
    fn a_broken_frame_is_dropped_and_stop_is_prompt() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut b = start(Box::new(|_, _| Ok(vec![])), true, events.clone());
        let p = Pipe::open(&b.pipe_path).unwrap();
        p.write_all(&[b'X', 3, 0, b'a', b'b', b'c']).unwrap();
        let mut x = [0u8; 1];
        assert!(!matches!(p.read(&mut x, Some(Duration::from_secs(5))), ReadRes::Data(_)));
        // an open connection that sends nothing must not keep stop() waiting
        let _idle = Pipe::open(&b.pipe_path).unwrap();
        let t = Instant::now();
        b.stop();
        assert!(t.elapsed() < Duration::from_secs(6), "stop took {:?}", t.elapsed());
        assert!(events.lock().unwrap().contains(&Event::BadFrame));
        b.stop(); // idempotent
    }
}
