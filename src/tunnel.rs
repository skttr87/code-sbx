//! Tunnel proxy: an HTTP proxy on 127.0.0.1:<OS-assigned port> for the window's
//! `--proxy-server`. Rules (see `decide`):
//!  * loopback target (127.0.0.1, localhost, [::1]) whose port is owned by a process in the sandbox
//!    job (GetExtendedTcpTable owner PID, all listeners) goes through the in-sandbox relay;
//!    every other loopback target (host services, the bridge itself, odd loopback forms) is refused
//!    and the host never connects to host loopback;
//!  * `vscode-cdn.net` and `*.vscode-cdn.net` are always refused (the window answers them locally);
//!  * other hosts: online mode connects directly from the host (CONNECT tunnelling, plain http
//!    forwarding); offline mode (a future switch, default online) refuses them.
//!
//! On plain-HTTP responses that came through the relay from a job-owned
//! loopback port, the origins `https://*.vscode-cdn.net` and `http://127.0.0.1:<IDE port>` are
//! APPENDED to an existing `frame-ancestors` directive. Nothing else is touched.
//!
//! Logging: method, scheme+host+port+path (no query) and the decision only.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER};

use crate::job::SandboxJob;
use crate::netutil::{
    Acceptor, Head, NetLog, Pipe, ReadRes, bind_exclusive_loopback, client_gone, ct_eq, deny, deny_with, log_path, parse_head,
    pump_tcp_pipe, pump_tcp_tcp, read_head,
};
use crate::relay::connect_line;
use crate::window_rules::ipv4_not_public;

const IDLE: Duration = Duration::from_secs(3600);
const RESPONSE_HEAD_WAIT: Duration = Duration::from_secs(300);
const MAX_RESPONSE_HEAD: usize = 64 * 1024;
pub const CDN_ORIGIN: &str = "https://*.vscode-cdn.net";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    /// External hosts are reached directly from the host (decision of 2026-12-01).
    Online,
    /// Future offline mode: every external host is refused.
    Offline,
}

#[derive(Debug, Clone, Copy)]
pub struct TunnelConfig {
    pub mode: NetMode,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self { mode: NetMode::Online }
    }
}

// ------------------------------------------------------------------ decision

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Through the in-sandbox relay; `ipv6` selects `[::1]` instead of `127.0.0.1`.
    Relay { ipv6: bool },
    /// Direct from the host (external host, online mode).
    Direct,
    Deny(String),
}

/// Which loopback families have job-owned listeners on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub v4: bool,
    pub v6: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum HostKind {
    Exact4,
    Exact6,
    Localhost,
    /// any other loopback or unspecified form (127.0.0.2, 0.0.0.0, ::ffff:127.0.0.1, x.localhost ...)
    LoopbackOther,
    External,
}

fn norm_host(h: &str) -> String {
    let h = h.trim();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn is_loopbackish(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_unspecified(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.to_ipv4_mapped().is_some_and(|m| m.is_loopback() || m.is_unspecified())
        }
    }
}

/// An address the host must never connect to for an external name: every private or special
/// IPv4 (shared with the link rule), IPv6 loopback, unspecified, unique-local fc00::/7, link-local
/// fe80::/10, multicast, and IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d) and NAT64
/// (64:ff9b::/96) forms of the IPv4 set.
pub fn ip_not_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => ipv4_not_public(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            let o = a.octets();
            let embedded = |b: [u8; 4]| ipv4_not_public(Ipv4Addr::from(b));
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
                || s[0] == 0x2002 // 6to4 2002::/16
                || (s[0] == 0x2001 && s[1] == 0) // Teredo 2001::/32
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) // 64:ff9b:1::/48 local-use NAT64
                || (s[..5] == [0; 5] && s[5] == 0xffff && embedded([o[12], o[13], o[14], o[15]]))
                || (s[..6] == [0; 6] && embedded([o[12], o[13], o[14], o[15]]))
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] && embedded([o[12], o[13], o[14], o[15]]))
        }
    }
}

fn classify(h: &str) -> HostKind {
    match h {
        "127.0.0.1" => HostKind::Exact4,
        "::1" => HostKind::Exact6,
        "localhost" => HostKind::Localhost,
        _ if h.ends_with(".localhost") => HostKind::LoopbackOther,
        _ => match h.parse::<IpAddr>() {
            Ok(ip) if is_loopbackish(ip) => HostKind::LoopbackOther,
            _ => HostKind::External,
        },
    }
}

/// The routing rule. `owner(port)` answers whether every loopback listener of that port belongs to
/// the sandbox job (Err = reason it does not).
pub fn decide(host: &str, port: u16, mode: NetMode, owner: &dyn Fn(u16) -> Result<Owner, String>) -> Decision {
    let h = norm_host(host);
    if h.is_empty() || port == 0 {
        return Decision::Deny("empty host or port 0".into());
    }
    if h == "vscode-cdn.net" || h.ends_with(".vscode-cdn.net") {
        return Decision::Deny("vscode-cdn.net is answered by the window, never reached".into());
    }
    let kind = classify(&h);
    match kind {
        HostKind::External => match mode {
            NetMode::Online => Decision::Direct,
            NetMode::Offline => Decision::Deny("offline mode: external hosts are denied".into()),
        },
        HostKind::LoopbackOther => Decision::Deny("loopback form that is not routed".into()),
        HostKind::Exact4 | HostKind::Exact6 | HostKind::Localhost => match owner(port) {
            Err(e) => Decision::Deny(format!("loopback port not job-owned: {e}")),
            Ok(o) => match kind {
                HostKind::Exact4 if o.v4 => Decision::Relay { ipv6: false },
                HostKind::Exact6 if o.v6 => Decision::Relay { ipv6: true },
                HostKind::Localhost if o.v4 => Decision::Relay { ipv6: false },
                HostKind::Localhost if o.v6 => Decision::Relay { ipv6: true },
                _ => Decision::Deny("no job-owned listener in that address family".into()),
            },
        },
    }
}

/// `host[:port]` or `[v6][:port]`. `default_port` None = the port is required.
pub fn parse_authority(a: &str, default_port: Option<u16>) -> Result<(String, u16), &'static str> {
    if a.is_empty() || a.len() > 255 || a.contains(['@', '\\', '%', '/', ' ', '?', '#']) {
        return Err("authority form");
    }
    let (host, port_s) = if let Some(rest) = a.strip_prefix('[') {
        let (ip, after) = rest.split_once(']').ok_or("authority form")?;
        let p = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or("authority form")?),
        };
        (format!("[{ip}]"), p)
    } else {
        match a.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => return Err("authority form"),
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (a.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err("empty host");
    }
    let port = match port_s {
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err("port form");
            }
            p.parse::<u16>().map_err(|_| "port range")?
        }
        None => default_port.ok_or("port required")?,
    };
    if port == 0 {
        return Err("port 0");
    }
    Ok((host, port))
}

// ------------------------------------------------------------------ listener ownership

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    v4: bool,
    v6: bool,
    pid: u32,
}

/// All TCP listeners that could receive a loopback connection to `port`.
/// IPv4 on 127.x or 0.0.0.0; IPv6 on `::` (dual stack: both), `::1` (v6) or `::ffff:127.x` (v4).
fn listeners(port: u16) -> Result<Vec<Row>, String> {
    let mut out = Vec::new();
    for (family, row_len) in [(2u32, 24usize), (23u32, 56usize)] {
        let mut size = 0u32;
        let mut buf: Vec<u32> = Vec::new();
        let mut rc = 122; // ERROR_INSUFFICIENT_BUFFER
        for _ in 0..5 {
            let ptr = if buf.is_empty() { null_mut() } else { buf.as_mut_ptr().cast() };
            rc = unsafe { GetExtendedTcpTable(ptr, &raw mut size, 0, family, TCP_TABLE_OWNER_PID_LISTENER, 0) };
            if rc != 122 {
                break;
            }
            buf = vec![0u32; (size as usize + 4096) / 4];
            size = (buf.len() * 4) as u32;
        }
        if rc != 0 || buf.is_empty() {
            return Err(format!("GetExtendedTcpTable(family {family}) error {rc}"));
        }
        let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_le_bytes()).collect();
        let u32_at = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let count = u32_at(0) as usize;
        for i in 0..count {
            let o = 4 + i * row_len;
            if o + row_len > bytes.len() {
                return Err("TCP table truncated".into());
            }
            // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
            // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid
            let (v4, v6, port_raw, pid) = if family == 2 {
                let a = &bytes[o + 4..o + 8];
                (a[0] == 127 || a == [0, 0, 0, 0], false, u32_at(o + 8), u32_at(o + 20))
            } else {
                let a = &bytes[o..o + 16];
                let mapped = a[..10] == [0u8; 10] && a[10..12] == [0xff, 0xff] && a[12] == 127;
                let any = a == [0u8; 16];
                let lo = a[..15] == [0u8; 15] && a[15] == 1;
                (any || mapped, any || lo, u32_at(o + 20), u32_at(o + 52))
            };
            if (v4 || v6) && u16::from_be((port_raw & 0xffff) as u16) == port {
                out.push(Row { v4, v6, pid });
            }
        }
    }
    Ok(out)
}

/// Every listener must exist inside the job, and there must be at least one.
fn judge_owner(rows: &[Row], job_pids: &[u32]) -> Result<Owner, String> {
    if rows.is_empty() {
        return Err("port not listening".into());
    }
    if let Some(r) = rows.iter().find(|r| !job_pids.contains(&r.pid)) {
        return Err(format!("listener pid {} is not in the sandbox job", r.pid));
    }
    Ok(Owner { v4: rows.iter().any(|r| r.v4), v6: rows.iter().any(|r| r.v6) })
}

fn sandbox_owner(port: u16, job: &SandboxJob) -> Result<Owner, String> {
    let rows = listeners(port)?;
    judge_owner(&rows, &job.live_pids()?)
}

// ------------------------------------------------------------------ origin rewrite of plain-HTTP responses

fn header_value_start(line: &str, name: &str) -> Option<usize> {
    let (n, _) = line.split_once(':')?;
    n.trim().eq_ignore_ascii_case(name).then(|| line.find(':').map_or(0, |c| c + 1))
}

/// (segment, separator) pairs of a CSP value; the separators `,` and `;` are kept so the value can
/// be put together again byte for byte.
fn csp_segments(value: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, c) in value.char_indices() {
        if c == ',' || c == ';' {
            out.push((&value[start..i], &value[i..i + 1]));
            start = i + 1;
        }
    }
    out.push((&value[start..], ""));
    out
}

/// The origins the response rewrite may append: our webview origin pattern and the IDE bridge origin.
pub fn h23_origins(ide_port: u16) -> Vec<String> {
    vec![CDN_ORIGIN.to_string(), format!("http://127.0.0.1:{ide_port}")]
}

/// Appends the origins (those not already listed) to the `frame-ancestors` directive of every
/// Content-Security-Policy header of a response head. A directive with `'none'` is left alone.
/// Returns the new head and whether anything changed. No source or directive is removed or
/// changed, no other header is touched, and the body is not part of `head`.
pub fn extend_frame_ancestors(head: &[u8], origins: &[String]) -> (Vec<u8>, bool) {
    let Ok(text) = std::str::from_utf8(head) else { return (head.to_vec(), false) };
    let mut changed = false;
    let mut lines: Vec<String> = Vec::new();
    for (i, line) in text.split("\r\n").enumerate() {
        let start = if i == 0 { None } else { header_value_start(line, "content-security-policy") };
        let Some(start) = start else {
            lines.push(line.to_string());
            continue;
        };
        let mut value = String::new();
        let mut line_changed = false;
        for (seg, sep) in csp_segments(&line[start..]) {
            let body = seg.trim_end();
            let mut toks = body.split_whitespace();
            if toks.next().is_some_and(|t| t.eq_ignore_ascii_case("frame-ancestors")) {
                let existing: Vec<&str> = toks.collect();
                let none = existing.iter().any(|t| t.eq_ignore_ascii_case("'none'"));
                let add: Vec<&String> = origins.iter().filter(|o| !existing.contains(&o.as_str())).collect();
                if !none && !add.is_empty() {
                    value.push_str(body);
                    for o in add {
                        value.push(' ');
                        value.push_str(o);
                    }
                    value.push_str(&seg[body.len()..]);
                    value.push_str(sep);
                    line_changed = true;
                    continue;
                }
            }
            value.push_str(seg);
            value.push_str(sep);
        }
        if line_changed {
            changed = true;
            lines.push(format!("{}{value}", &line[..start]));
        } else {
            lines.push(line.to_string());
        }
    }
    if changed { (lines.join("\r\n").into_bytes(), true) } else { (head.to_vec(), false) }
}

// ------------------------------------------------------------------ connections

struct Ctx {
    job: Arc<SandboxJob>,
    relay_pipe: String,
    ide_port: u16,
    proxy_port: u16,
    cfg: TunnelConfig,
    log: Arc<NetLog>,
    /// the exact `Proxy-Authorization` value every request must carry (F5)
    auth: String,
    /// the host's own interface addresses (never reachable through the tunnel)
    local: LocalAddrs,
}

/// User name of the per-launch proxy credential (the password is random per launch, F5).
pub const PROXY_USER: &str = "code-sbx";

/// `Basic base64(user:password)`.
fn basic_value(user: &str, password: &str) -> String {
    format!("Basic {}", crate::mcp_shell::base64(format!("{user}:{password}").as_bytes()))
}

/// F5: the request carries the per-launch credential (constant-time comparison; the value is never logged).
fn proxy_auth_ok(h: &Head, expected: &str) -> bool {
    h.headers
        .iter()
        .filter(|x| x.name == "proxy-authorization")
        .any(|x| ct_eq(x.value.trim().as_bytes(), expected.as_bytes()))
}

impl Ctx {
    fn owner(&self, port: u16) -> Result<Owner, String> {
        if port == self.ide_port || port == self.proxy_port {
            return Err("host bridge or proxy port".into());
        }
        sandbox_owner(port, &self.job)
    }

    fn decide(&self, host: &str, port: u16) -> Decision {
        decide(host, port, self.cfg.mode, &|p| self.owner(p))
    }
}

fn describe(d: &Decision) -> String {
    match d {
        Decision::Relay { ipv6 } => format!("allow via sandbox relay{}", if *ipv6 { " (ipv6)" } else { "" }),
        Decision::Direct => "allow direct (online mode)".to_string(),
        Decision::Deny(r) => format!("deny ({r})"),
    }
}

/// Addresses of an external host that the host may connect to: every private or special address
/// (loopback, LAN, link-local, CGNAT, multicast, reserved, unique-local ...) is dropped after DNS
/// resolution, so a name or odd numeric form that resolves there never reaches host or LAN services.
/// The caller connects only to the returned (checked) addresses.
/// An address inside an on-link network of the host (`local`) is refused too, in any spelling
/// (an IPv4-mapped IPv6 form is compared as IPv4). Like the broker, a name with any such address is
/// refused as a whole (empty result), so a mixed public/private answer is never half-used.
pub fn filter_external(addrs: Vec<SocketAddr>, local: &[LocalNet]) -> Vec<SocketAddr> {
    if addrs.iter().any(|a| ip_not_public(a.ip()) || local.iter().any(|l| l.contains(a.ip()))) {
        return Vec::new();
    }
    addrs
}

/// One unicast address of the host with its on-link prefix length: every address inside that prefix is on the
/// host's own network (a LAN device with a global IPv6 or public IPv4 address included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl LocalNet {
    /// True when `ip` lies in this network. Both sides are compared in canonical form (an IPv4-mapped IPv6 is
    /// IPv4); different families never match.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (net, prefix) = match self.addr {
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(m) => (IpAddr::V4(m), if self.prefix >= 96 { self.prefix - 96 } else { 32 }),
                None => (self.addr, self.prefix),
            },
            IpAddr::V4(_) => (self.addr, self.prefix),
        };
        match (net, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).checked_shr(32u32.saturating_sub(u32::from(prefix))).unwrap_or(0) == 0,
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).checked_shr(128u32.saturating_sub(u32::from(prefix))).unwrap_or(0) == 0,
            _ => false,
        }
    }
}

impl From<IpAddr> for LocalNet {
    /// The exact address (full-length prefix).
    fn from(addr: IpAddr) -> Self {
        Self { addr, prefix: if addr.is_ipv4() { 32 } else { 128 } }
    }
}

/// Prefix length to trust for an adapter address: a too-broad prefix must never block the internet, so IPv4 uses
/// the reported length only within 16..=32 and IPv6 only within 48..=128; anything else means the exact address.
fn sane_prefix(ip: IpAddr, len: u8) -> u8 {
    match ip {
        IpAddr::V4(_) if (16..=32).contains(&len) => len,
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) if (48..=128).contains(&len) => len,
        IpAddr::V6(_) => 128,
    }
}

/// The host's own unicast addresses with their on-link prefixes (all adapters), refreshed at most every 30 s
/// (F1 follow-up R3a).
pub struct LocalAddrs {
    cache: std::sync::Mutex<(Option<Instant>, Vec<LocalNet>)>,
    source: Box<dyn Fn() -> Vec<LocalNet> + Send + Sync>,
}

const LOCAL_REFRESH: Duration = Duration::from_secs(30);

impl LocalAddrs {
    /// Enumerates through GetAdaptersAddresses.
    pub fn system() -> Self {
        Self::with_source(Box::new(enumerate_local_addresses))
    }

    pub fn with_source(source: Box<dyn Fn() -> Vec<LocalNet> + Send + Sync>) -> Self {
        Self { cache: std::sync::Mutex::new((None, Vec::new())), source }
    }

    pub fn get(&self) -> Vec<LocalNet> {
        self.get_at(Instant::now())
    }

    pub fn get_at(&self, now: Instant) -> Vec<LocalNet> {
        let mut g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.is_none_or(|t| now.saturating_duration_since(t) >= LOCAL_REFRESH) {
            let fresh = (self.source)();
            // a failed enumeration (empty) keeps the previous list
            if !fresh.is_empty() || g.0.is_none() {
                g.1 = fresh;
            }
            g.0 = Some(now);
        }
        g.1.clone()
    }
}

/// Unicast addresses of every adapter with their on-link prefix (read-only system query).
fn enumerate_local_addresses() -> Vec<LocalNet> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH};
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_IN, SOCKADDR_IN6};
    let mut out = Vec::new();
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut rc = 111; // ERROR_BUFFER_OVERFLOW
    for _ in 0..4 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        rc = unsafe {
            GetAdaptersAddresses(
                0,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        if rc != 111 {
            break;
        }
    }
    if rc != 0 {
        return out;
    }
    unsafe {
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let mut u = (*adapter).FirstUnicastAddress;
            while !u.is_null() {
                let sa = (*u).Address.lpSockaddr;
                if !sa.is_null() {
                    let ip = match (*sa).sa_family {
                        2 => Some(IpAddr::from((*sa.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes())),
                        23 => Some(IpAddr::from((*sa.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte)),
                        _ => None,
                    };
                    if let Some(addr) = ip {
                        out.push(LocalNet { addr, prefix: sane_prefix(addr, (*u).OnLinkPrefixLength) });
                    }
                }
                u = (*u).Next;
            }
            adapter = (*adapter).Next;
        }
    }
    out
}

/// Reason text of a refused private address (the callers answer 403 for it).
const REFUSED_PRIVATE: &str = "refused: private address";

fn connect_external(host: &str, port: u16, local: &LocalAddrs) -> Result<TcpStream, String> {
    let h = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(host);
    let all: Vec<SocketAddr> = (h, port).to_socket_addrs().map_err(|e| format!("resolve: {e}"))?.collect();
    let any = !all.is_empty();
    let addrs = filter_external(all, &local.get());
    if addrs.is_empty() {
        return Err(if any { REFUSED_PRIVATE.into() } else { "no address".into() });
    }
    let mut last = "no address".to_string();
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect: {e}"),
        }
    }
    Err(last)
}

/// A direct connection failed: a private address is refused (403, host + reason logged), anything
/// else is a 502.
fn external_failed(tcp: &mut TcpStream, ctx: &Ctx, id: usize, host: &str, e: &str) {
    if e == REFUSED_PRIVATE {
        ctx.log.log(&format!("tunnel {id}: {host} {REFUSED_PRIVATE}"));
        deny(tcp, 403, "tunnel");
    } else {
        ctx.log.log(&format!("tunnel {id}: 502 {e}"));
        deny(tcp, 502, "tunnel");
    }
}

/// Open the relay pipe, check that its server is a job process, and ask for the loopback port.
fn open_relay(ctx: &Ctx, ipv6: bool, port: u16) -> Result<Pipe, String> {
    let f = Pipe::open(&ctx.relay_pipe)?;
    let Some(pid) = f.server_pid() else {
        return Err("relay pipe server unknown".into());
    };
    if !ctx.job.live_pids()?.contains(&pid) {
        return Err("relay pipe server is not a sandbox job process".into());
    }
    f.write_all(connect_line(ipv6, port).as_bytes()).map_err(|e| format!("relay write: {e}"))?;
    Ok(f)
}

/// Request head for an upstream that expects origin-form: our Host, no proxy headers, close unless
/// it is a WebSocket upgrade.
fn origin_form_head(h: &Head, path: &str, authority: &str) -> Vec<u8> {
    let upgrade = h.is_websocket_upgrade();
    let conn = h.connection_tokens();
    let mut out = format!("{} {path} HTTP/1.1\r\nHost: {authority}\r\n", h.method).into_bytes();
    for x in &h.headers {
        let n = x.name.as_str();
        if matches!(n, "host" | "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive" | "upgrade")
            || conn.iter().any(|t| t == n)
        {
            continue;
        }
        out.extend_from_slice(x.raw.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(if upgrade {
        b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n".as_slice()
    } else {
        b"Connection: close\r\n\r\n".as_slice()
    });
    out
}

// ------------------------------------------------------------------ one request per connection

/// Wake-up interval while waiting for upstream or client data (checks for the end of the exchange).
const TICK: Duration = Duration::from_secs(1);

/// The other end of a plain-http exchange: the relay pipe or a direct TCP connection.
trait Upstream: Sync {
    fn send(&self, b: &[u8]) -> std::io::Result<()>;
    /// Data, Timeout (after about one TICK) or Eof.
    fn recv(&self, b: &mut [u8]) -> ReadRes;
    /// End the connection (wakes a blocked send or recv).
    fn abort(&self);
}

impl Upstream for Pipe {
    fn send(&self, b: &[u8]) -> std::io::Result<()> {
        self.write_all(b)
    }
    fn recv(&self, b: &mut [u8]) -> ReadRes {
        self.read(b, Some(TICK))
    }
    fn abort(&self) {
        self.cancel();
    }
}

/// The caller sets a read timeout of TICK first.
impl Upstream for TcpStream {
    fn send(&self, b: &[u8]) -> std::io::Result<()> {
        let mut s: &TcpStream = self;
        s.write_all(b)
    }
    fn recv(&self, b: &mut [u8]) -> ReadRes {
        let mut s: &TcpStream = self;
        match std::io::Read::read(&mut s, b) {
            Ok(0) => ReadRes::Eof,
            Ok(n) => ReadRes::Data(n),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => ReadRes::Timeout,
            Err(_) => ReadRes::Eof,
        }
    }
    fn abort(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

/// How a plain-http exchange ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The response went to the client (or one side ended); the connection is closed.
    Closed(String),
    /// 101 to a WebSocket upgrade: the head and the bytes after it were passed on, the caller relays
    /// the connection byte for byte from here.
    Upgraded,
    /// Nothing usable came back: answer this status (nothing final reached the client yet).
    Fail(u16, String),
}

fn header_name_is(line: &[u8], names: &[&str]) -> bool {
    line.iter()
        .position(|&c| c == b':')
        .is_some_and(|c| names.iter().any(|n| line[..c].trim_ascii().eq_ignore_ascii_case(n.as_bytes())))
}

/// The final response head the client sees always ends the connection: `Connection`,
/// `Keep-Alive` and `Proxy-Connection` are dropped and `Connection: close` is added, so the window
/// never sends a second request over a connection whose first request decided where it goes.
pub fn close_response_head(head: &[u8]) -> Vec<u8> {
    let body = head.strip_suffix(b"\r\n\r\n").unwrap_or(head);
    let mut out = Vec::with_capacity(head.len() + 19);
    for (i, line) in body.split(|&c| c == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if i > 0 && header_name_is(line, &["connection", "keep-alive", "proxy-connection"]) {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

/// The single value of a header in a response head (`None`: absent, or several different values).
fn response_header(head: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut found: Option<Vec<u8>> = None;
    for line in head.split(|&c| c == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if header_name_is(line, &[name]) {
            let c = line.iter().position(|&c| c == b':').unwrap_or(0);
            let v = line[c + 1..].trim_ascii().to_vec();
            if found.as_ref().is_some_and(|f| *f != v) {
                return None;
            }
            found = Some(v);
        }
    }
    found
}

/// Body bytes that belong to the response (`None` = until the upstream closes).
fn response_body_len(head: &[u8], method: &str, status: u16) -> Option<u64> {
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return Some(0);
    }
    if response_header(head, "transfer-encoding").is_some() {
        return None;
    }
    response_header(head, "content-length")
        .and_then(|v| std::str::from_utf8(&v).ok()?.parse::<u64>().ok())
}

/// Request body bytes to forward after the head (`None` = chunked: until the final response head).
/// Ambiguous framing is refused (answered with 400): Transfer-Encoding together with
/// Content-Length, a Transfer-Encoding other than one `chunked`, a repeated or unparsable
/// Content-Length, and bytes sent after the head of an upgrade request (`extra_len`).
fn request_framing(h: &Head, extra_len: usize) -> Result<Option<u64>, &'static str> {
    let te: Vec<&str> = h.headers.iter().filter(|x| x.name == "transfer-encoding").map(|x| x.value.as_str()).collect();
    let cl: Vec<&str> = h.headers.iter().filter(|x| x.name == "content-length").map(|x| x.value.as_str()).collect();
    if h.is_websocket_upgrade() && extra_len > 0 {
        return Err("bytes after an upgrade request head");
    }
    if !te.is_empty() {
        if !cl.is_empty() {
            return Err("Transfer-Encoding together with Content-Length");
        }
        if te.len() != 1 || !te[0].eq_ignore_ascii_case("chunked") {
            return Err("unsupported Transfer-Encoding");
        }
        return Ok(None);
    }
    match cl.as_slice() {
        [] => Ok(Some(0)),
        [v] if !v.is_empty() && v.len() <= 19 && v.bytes().all(|c| c.is_ascii_digit()) => {
            v.parse().map(Some).map_err(|_| "unparsable Content-Length")
        }
        [_] => Err("unparsable Content-Length"),
        _ => Err("repeated Content-Length"),
    }
}

/// Client -> upstream during one exchange: only the request body (`left` bytes, or everything until
/// the final response head for chunked bodies); every later byte (a second request on the same
/// connection, with its own Proxy-Authorization) is read and dropped, never forwarded.
fn pump_request_body(
    tcp: &TcpStream,
    up: &dyn Upstream,
    mut left: Option<u64>,
    extra: &[u8],
    final_sent: &AtomicBool,
    stop: &AtomicBool,
    client_closed: &AtomicBool,
) {
    let mut broken = false;
    let mut forward = |b: &[u8], left: &mut Option<u64>| {
        if broken || final_sent.load(Ordering::SeqCst) {
            return;
        }
        let k = left.map_or(b.len(), |l| usize::try_from(l).unwrap_or(usize::MAX).min(b.len()));
        if k > 0 && up.send(&b[..k]).is_err() {
            broken = true;
        }
        if let Some(l) = left.as_mut() {
            *l -= k as u64;
        }
    };
    forward(extra, &mut left);
    let mut buf = vec![0u8; 16 * 1024];
    let mut r: &TcpStream = tcp;
    while !stop.load(Ordering::SeqCst) {
        match std::io::Read::read(&mut r, &mut buf) {
            Ok(0) => break,
            Ok(n) => forward(&buf[..n], &mut left),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    client_closed.store(true, Ordering::SeqCst);
}

/// Upstream -> client: the response body after the final head, at most `len` bytes (a hostile
/// upstream that sends more, e.g. a second response for a second request it hopes for, is cut off).
fn copy_response_body(tcp: &TcpStream, up: &dyn Upstream, rest: &[u8], len: Option<u64>, client_closed: &AtomicBool) -> Outcome {
    let mut left = len;
    let mut w: &TcpStream = tcp;
    let mut give = |b: &[u8], left: &mut Option<u64>| -> bool {
        let k = left.map_or(b.len(), |l| usize::try_from(l).unwrap_or(usize::MAX).min(b.len()));
        if let Some(l) = left.as_mut() {
            *l -= k as u64;
        }
        w.write_all(&b[..k]).is_ok()
    };
    if !give(rest, &mut left) {
        return Outcome::Closed("client gone".into());
    }
    let mut tmp = vec![0u8; 64 * 1024];
    let mut last = Instant::now();
    loop {
        if left == Some(0) {
            return Outcome::Closed("response complete".into());
        }
        match up.recv(&mut tmp) {
            ReadRes::Data(n) => {
                last = Instant::now();
                if !give(&tmp[..n], &mut left) {
                    return Outcome::Closed("client gone".into());
                }
            }
            ReadRes::Timeout => {
                if client_closed.load(Ordering::SeqCst) {
                    return Outcome::Closed("client closed".into());
                }
                if last.elapsed() > IDLE {
                    return Outcome::Closed("idle".into());
                }
            }
            ReadRes::Eof => return Outcome::Closed("upstream eof".into()),
        }
    }
}

/// One plain-http exchange: send `req` (origin form, `Connection: close`), forward the request
/// body only, pass interim heads on, rewrite the final head to `Connection: close` (plus the origin rewrite on
/// relayed responses: `h23` = (port, origins)), pass exactly its body on and end. Only a 101 answer
/// to a WebSocket upgrade request turns into a byte relay (`Outcome::Upgraded`, done by the caller).
/// `body` is the checked framing from `request_framing`.
#[allow(clippy::too_many_arguments)]
fn http_exchange(
    tcp: &TcpStream,
    up: &dyn Upstream,
    h: &Head,
    body: Option<u64>,
    req: &[u8],
    extra: &[u8],
    h23: Option<(u16, &[String])>,
    log: &NetLog,
) -> Outcome {
    let upgrade = h.is_websocket_upgrade();
    // the head and the body bytes already read go out before any answer is awaited
    let mut left = if upgrade { Some(0) } else { body };
    let first = left.map_or(extra.len(), |l| usize::try_from(l).unwrap_or(usize::MAX).min(extra.len()));
    if let Some(l) = left.as_mut() {
        *l = l.saturating_sub(first as u64);
    }
    if up.send(req).is_err() || (first > 0 && up.send(&extra[..first]).is_err()) {
        return Outcome::Fail(502, "upstream write failed".into());
    }
    let final_sent = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let client_closed = AtomicBool::new(false);
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(TICK));
    std::thread::scope(|s| {
        let pump = (!upgrade)
            .then(|| s.spawn(|| pump_request_body(tcp, up, left, &extra[first..], &final_sent, &stop, &client_closed)));
        let r = read_responses(tcp, up, h, upgrade, h23, log, &final_sent, &client_closed);
        stop.store(true, Ordering::SeqCst);
        if r != Outcome::Upgraded {
            up.abort();
        }
        // repeat the wake-ups until the body pump has really stopped: an abort that lands just before
        // the pump issues its next write to a server that stopped reading would otherwise be lost
        if let Some(p) = pump {
            while !p.is_finished() {
                up.abort();
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        r
    })
}

#[allow(clippy::too_many_arguments)]
fn read_responses(
    tcp: &TcpStream,
    up: &dyn Upstream,
    h: &Head,
    upgrade: bool,
    h23: Option<(u16, &[String])>,
    log: &NetLog,
    final_sent: &AtomicBool,
    client_closed: &AtomicBool,
) -> Outcome {
    let mut w: &TcpStream = tcp;
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 16 * 1024];
    let end = Instant::now() + RESPONSE_HEAD_WAIT;
    loop {
        if let Some(pos) = buf.windows(4).position(|x| x == b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            let status: u16 = std::str::from_utf8(&buf)
                .ok()
                .and_then(|t| t.split(' ').nth(1))
                .and_then(|s| s.get(..3))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if status == 0 || !buf.starts_with(b"HTTP/1.") {
                return Outcome::Fail(502, "unparsable response".into());
            }
            if status == 101 {
                if !upgrade {
                    return Outcome::Fail(502, "101 to a request without an upgrade".into());
                }
                final_sent.store(true, Ordering::SeqCst);
                if w.write_all(&buf).is_err() || w.write_all(&rest).is_err() {
                    return Outcome::Closed("client gone".into());
                }
                return Outcome::Upgraded;
            }
            if status < 200 {
                if w.write_all(&buf).is_err() {
                    return Outcome::Closed("client gone".into());
                }
                buf = rest;
                continue;
            }
            let mut head = close_response_head(&buf);
            if let Some((port, origins)) = h23 {
                let (x, changed) = extend_frame_ancestors(&head, origins);
                log.log(&format!("H23 port={port} extended: {}", if changed { "yes" } else { "no" }));
                head = x;
            }
            // no request byte is forwarded once the final head is on its way
            final_sent.store(true, Ordering::SeqCst);
            if w.write_all(&head).is_err() {
                return Outcome::Closed("client gone".into());
            }
            return copy_response_body(tcp, up, &rest, response_body_len(&buf, &h.method, status), client_closed);
        }
        if buf.len() > MAX_RESPONSE_HEAD {
            return Outcome::Fail(502, "response head too large".into());
        }
        match up.recv(&mut tmp) {
            ReadRes::Data(n) => buf.extend_from_slice(&tmp[..n]),
            ReadRes::Timeout => {
                let gone = if upgrade { client_gone(tcp) } else { client_closed.load(Ordering::SeqCst) };
                if Instant::now() >= end || gone {
                    return Outcome::Closed("no response".into());
                }
            }
            ReadRes::Eof => return Outcome::Fail(502, "no response (connect failed or server gone)".into()),
        }
    }
}

fn handle(mut tcp: TcpStream, ctx: &Ctx, id: usize) {
    let (head, extra) = match read_head(&mut tcp) {
        Ok(x) => x,
        Err(code) => {
            ctx.log.log(&format!("tunnel {id}: {code} while reading the request head"));
            return deny(&mut tcp, code, "tunnel");
        }
    };
    let h = match parse_head(&head) {
        Ok(h) => h,
        Err(why) => {
            ctx.log.log(&format!("tunnel {id}: deny 400 ({why})"));
            return deny(&mut tcp, 400, "tunnel");
        }
    };
    if !proxy_auth_ok(&h, &ctx.auth) {
        ctx.log.log(&format!("tunnel {id}: 407 proxy credential missing or wrong (nothing reached)"));
        return deny_with(&mut tcp, 407, "tunnel", "Proxy-Authenticate: Basic realm=\"code-sbx\"\r\n");
    }
    if h.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(tcp, &h, extra, ctx, id)
    } else {
        handle_http(tcp, &h, extra, ctx, id)
    }
}

fn handle_connect(mut tcp: TcpStream, h: &Head, extra: Vec<u8>, ctx: &Ctx, id: usize) {
    let (host, port) = match parse_authority(&h.target, None) {
        Ok(x) => x,
        Err(why) => {
            ctx.log.log(&format!("tunnel {id}: deny CONNECT ({why})"));
            return deny(&mut tcp, 400, "tunnel");
        }
    };
    let d = ctx.decide(&host, port);
    ctx.log.log(&format!("tunnel {id}: CONNECT {host}:{port} {}", describe(&d)));
    const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    match d {
        Decision::Deny(_) => deny(&mut tcp, 403, "tunnel"),
        Decision::Relay { ipv6 } => {
            let pipe = match open_relay(ctx, ipv6, port) {
                Ok(p) => p,
                Err(e) => {
                    ctx.log.log(&format!("tunnel {id}: 502 {e}"));
                    return deny(&mut tcp, 502, "tunnel");
                }
            };
            if tcp.write_all(OK).is_err() || (!extra.is_empty() && pipe.write_all(&extra).is_err()) {
                return;
            }
            let (why, up, down) = pump_tcp_pipe(&tcp, &pipe, Some(IDLE));
            ctx.log.log(&format!("tunnel {id}: closed ({why}) up={up}B down={down}B"));
        }
        Decision::Direct => {
            let mut up = match connect_external(&host, port, &ctx.local) {
                Ok(s) => s,
                Err(e) => return external_failed(&mut tcp, ctx, id, &host, &e),
            };
            if tcp.write_all(OK).is_err() || (!extra.is_empty() && up.write_all(&extra).is_err()) {
                return;
            }
            let (why, a, b) = pump_tcp_tcp(tcp, up, Some(IDLE));
            ctx.log.log(&format!("tunnel {id}: closed ({why}) up={a}B down={b}B"));
        }
    }
}

fn handle_http(mut tcp: TcpStream, h: &Head, extra: Vec<u8>, ctx: &Ctx, id: usize) {
    let t = &h.target;
    if t.len() < 7 || !t.as_bytes()[..7].eq_ignore_ascii_case(b"http://") || t.contains('#') {
        ctx.log.log(&format!("tunnel {id}: deny 400 (not an absolute-form http request)"));
        return deny(&mut tcp, 400, "tunnel");
    }
    let rest = &t[7..];
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(cut);
    let path = if tail.starts_with('/') { tail.to_string() } else { format!("/{tail}") };
    let (host, port) = match parse_authority(authority, Some(80)) {
        Ok(x) => x,
        Err(why) => {
            ctx.log.log(&format!("tunnel {id}: deny {} http ({why})", h.method));
            return deny(&mut tcp, 403, "tunnel");
        }
    };
    let body = match request_framing(h, extra.len()) {
        Ok(b) => b,
        Err(why) => {
            ctx.log.log(&format!("tunnel {id}: deny 400 {} http ({why})", h.method));
            return deny(&mut tcp, 400, "tunnel");
        }
    };
    let d = ctx.decide(&host, port);
    ctx.log.log(&format!("tunnel {id}: {} http://{host}:{port}{} {}", h.method, log_path(&path), describe(&d)));
    let req = origin_form_head(h, &path, authority);
    match d {
        Decision::Deny(_) => deny(&mut tcp, 403, "tunnel"),
        Decision::Relay { ipv6 } => {
            let pipe = match open_relay(ctx, ipv6, port) {
                Ok(p) => p,
                Err(e) => {
                    ctx.log.log(&format!("tunnel {id}: 502 {e}"));
                    return deny(&mut tcp, 502, "tunnel");
                }
            };
            let origins = h23_origins(ctx.ide_port);
            match http_exchange(&tcp, &pipe, h, body, &req, &extra, Some((port, &origins)), &ctx.log) {
                Outcome::Upgraded => {
                    let (why, up, down) = pump_tcp_pipe(&tcp, &pipe, Some(IDLE));
                    ctx.log.log(&format!("tunnel {id}: closed ({why}) up={up}B down={down}B"));
                }
                Outcome::Closed(why) => ctx.log.log(&format!("tunnel {id}: closed ({why}), one request")),
                Outcome::Fail(code, why) => {
                    ctx.log.log(&format!("tunnel {id}: {code} {why} (sandbox)"));
                    deny(&mut tcp, code, "tunnel");
                }
            }
        }
        Decision::Direct => {
            let up = match connect_external(&host, port, &ctx.local) {
                Ok(s) => s,
                Err(e) => return external_failed(&mut tcp, ctx, id, &host, &e),
            };
            let _ = up.set_read_timeout(Some(TICK));
            match http_exchange(&tcp, &up, h, body, &req, &extra, None, &ctx.log) {
                Outcome::Upgraded => {
                    let (why, a, b) = pump_tcp_tcp(tcp, up, Some(IDLE));
                    ctx.log.log(&format!("tunnel {id}: closed ({why}) up={a}B down={b}B"));
                }
                Outcome::Closed(why) => ctx.log.log(&format!("tunnel {id}: closed ({why}), one request")),
                Outcome::Fail(code, why) => {
                    ctx.log.log(&format!("tunnel {id}: {code} {why}"));
                    deny(&mut tcp, code, "tunnel");
                }
            }
        }
    }
}

/// The running proxy. Dropping it stops accepting and closes the port.
pub struct Tunnel {
    acceptor: Acceptor,
    /// per-launch proxy password (F5); never logged
    secret: String,
}

impl Tunnel {
    /// Listen on 127.0.0.1 with an OS-assigned port. `relay_pipe` is the host path of the relay's
    /// pipe, `ide_port` the bridge port (used by the origin rewrite and never routable through the tunnel).
    pub fn start(
        job: Arc<SandboxJob>,
        relay_pipe: String,
        ide_port: u16,
        cfg: TunnelConfig,
        log: Arc<NetLog>,
    ) -> Result<Self, String> {
        let listener = bind_exclusive_loopback(0).map_err(|e| format!("tunnel bind failed: {e}"))?;
        let proxy_port = listener.local_addr().map_err(|e| format!("tunnel address: {e}"))?.port();
        log.log(&format!("tunnel listening 127.0.0.1:{proxy_port} mode={:?}", cfg.mode));
        let secret = crate::ide_server::random_hex(16)?;
        let auth = basic_value(PROXY_USER, &secret);
        let local = LocalAddrs::system();
        local.get(); // enumerate once at start
        let ctx = Ctx { job, relay_pipe, ide_port, proxy_port, cfg, log, auth, local };
        Ok(Self { acceptor: Acceptor::spawn(listener, "tunnel", move |tcp, id| handle(tcp, &ctx, id)), secret })
    }

    /// The per-launch proxy password the window answers the 407 challenge with.
    pub fn password(&self) -> &str {
        &self.secret
    }

    /// The `Proxy-Authorization` header value (tests).
    #[cfg(test)]
    pub fn auth_value(&self) -> String {
        basic_value(PROXY_USER, &self.secret)
    }

    pub fn port(&self) -> u16 {
        self.acceptor.port()
    }

    pub fn stop(&mut self) {
        self.acceptor.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(ports: &'static [u16]) -> impl Fn(u16) -> Result<Owner, String> {
        move |p| {
            if ports.contains(&p) { Ok(Owner { v4: true, v6: false }) } else { Err("not job-owned".into()) }
        }
    }

    fn d(host: &str, port: u16, mode: NetMode) -> Decision {
        decide(host, port, mode, &owned(&[5000]))
    }

    #[test]
    fn loopback_of_a_job_owned_port_goes_through_the_relay() {
        for h in ["127.0.0.1", "localhost", "LocalHost.", "[127.0.0.1]"] {
            assert_eq!(d(h, 5000, NetMode::Online), Decision::Relay { ipv6: false }, "{h}");
        }
        let v6 = decide("[::1]", 5000, NetMode::Online, &|_| Ok(Owner { v4: false, v6: true }));
        assert_eq!(v6, Decision::Relay { ipv6: true });
        // localhost falls back to ::1 only when nothing owned listens on 127.0.0.1
        let lh = decide("localhost", 5000, NetMode::Online, &|_| Ok(Owner { v4: false, v6: true }));
        assert_eq!(lh, Decision::Relay { ipv6: true });
        // an explicit family without an owned listener there is refused
        assert!(matches!(d("[::1]", 5000, NetMode::Online), Decision::Deny(_)));
    }

    #[test]
    fn loopback_that_is_not_job_owned_is_denied_in_every_mode() {
        for mode in [NetMode::Online, NetMode::Offline] {
            for h in ["127.0.0.1", "localhost", "[::1]"] {
                assert!(matches!(d(h, 6000, mode), Decision::Deny(_)), "{h} {mode:?}");
            }
        }
    }

    #[test]
    fn other_loopback_forms_are_never_routed_or_connected() {
        for h in ["127.0.0.2", "0.0.0.0", "[::]", "[::ffff:127.0.0.1]", "x.localhost", "a.b.localhost.", "[0:0:0:0:0:0:0:1]"] {
            assert!(matches!(d(h, 5000, NetMode::Online), Decision::Deny(_)), "{h}");
        }
    }

    #[test]
    fn vscode_cdn_is_always_denied() {
        for mode in [NetMode::Online, NetMode::Offline] {
            for h in ["x.vscode-cdn.net", "abc.def.VSCODE-CDN.NET", "vscode-cdn.net", "x.vscode-cdn.net."] {
                assert!(matches!(d(h, 443, mode), Decision::Deny(_)), "{h}");
            }
        }
        // a look-alike is an ordinary external host
        assert_eq!(d("evilvscode-cdn.net", 443, NetMode::Online), Decision::Direct);
        assert_eq!(d("vscode-cdn.net.example.com", 443, NetMode::Online), Decision::Direct);
    }

    #[test]
    fn external_hosts_are_direct_online_and_denied_offline() {
        assert_eq!(d("open-vsx.org", 443, NetMode::Online), Decision::Direct);
        assert_eq!(d("93.184.216.34", 80, NetMode::Online), Decision::Direct);
        assert!(matches!(d("open-vsx.org", 443, NetMode::Offline), Decision::Deny(_)));
        assert_eq!(TunnelConfig::default().mode, NetMode::Online);
        assert!(matches!(d("", 80, NetMode::Online), Decision::Deny(_)));
        assert!(matches!(d("example.com", 0, NetMode::Online), Decision::Deny(_)));
    }

    #[test]
    fn resolved_loopback_addresses_are_dropped_before_connecting() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let kept = filter_external(vec![a("127.0.0.1:80"), a("[::1]:80"), a("0.0.0.0:80"), a("[::ffff:127.0.0.1]:80"), a("93.184.216.34:80")], &[]);
        assert!(kept.is_empty(), "a name that also resolves to loopback is refused as a whole");
        assert_eq!(filter_external(vec![a("93.184.216.34:80")], &[]), vec![a("93.184.216.34:80")]);
    }

    #[test]
    fn private_and_special_addresses_are_dropped_after_resolution() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let bad = [
            "10.0.0.1:80", "10.255.255.255:80", "172.16.0.1:80", "172.31.255.255:80", "192.168.1.1:80", "169.254.169.254:80",
            "100.64.0.1:80", "100.127.255.255:80", "0.1.2.3:80", "127.0.0.1:80", "127.255.0.1:80", "224.0.0.1:80", "239.1.1.1:80",
            "240.0.0.1:80", "255.255.255.255:80", "[::1]:80", "[::]:80", "[fc00::1]:80", "[fd12:3456::1]:80", "[fe80::1]:80",
            "[febf::1]:80", "[ff02::1]:80", "[::ffff:10.0.0.1]:80", "[::ffff:192.168.0.5]:80", "[::ffff:127.0.0.1]:80",
            "[::192.168.0.5]:80", "[::10.0.0.1]:80", "[64:ff9b::a00:1]:80",
        ];
        for s in bad {
            assert!(filter_external(vec![a(s)], &[]).is_empty(), "{s} must be refused");
        }
        let good = ["93.184.216.34:80", "172.15.0.1:80", "172.32.0.1:80", "100.63.0.1:80", "100.128.0.1:80", "[2606:4700::1111]:443", "[::ffff:93.184.216.34]:80"];
        for s in good {
            assert_eq!(filter_external(vec![a(s)], &[]), vec![a(s)], "{s} must stay");
        }
        // a name that resolves to a mix is refused as a whole (same as the broker)
        assert!(filter_external(vec![a("192.168.1.9:80"), a("93.184.216.34:80")], &[]).is_empty());
    }

    #[test]
    fn transition_ranges_benchmarking_and_protocol_ranges_are_refused() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        for s in [
            "198.18.0.1:80", "198.19.255.255:80", "192.0.0.1:80", "192.0.0.255:80", "[2002::1]:80", "[2002:c000:204::1]:80",
            "[2001::1]:80", "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:80", "[fec0::1]:80", "[feff::1]:80", "[64:ff9b:1::1]:80", "[64:ff9b:1:ffff::1]:80",
        ] {
            assert!(filter_external(vec![a(s)], &[]).is_empty(), "{s} must be refused");
        }
        // neighbours of those ranges stay reachable
        for s in ["198.17.0.1:80", "198.20.0.1:80", "192.0.1.1:80", "192.0.2.1:80", "[2001:db8::1]:80", "[2001:1::1]:80", "[2003::1]:80", "[64:ff9b::5db8:d822]:80", "[64:ff9b:2::1]:80"] {
            // 192.0.2.1 and 2001:db8 are documentation ranges, not in the refused list
            assert_eq!(filter_external(vec![a(s)], &[]), vec![a(s)], "{s} must stay");
        }
    }

    #[test]
    fn the_hosts_own_interface_addresses_are_refused_in_any_spelling() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let local: Vec<LocalNet> = vec![LocalNet::from("203.0.113.7".parse::<IpAddr>().unwrap()), LocalNet::from("2606:4700:abcd::5".parse::<IpAddr>().unwrap())];
        for s in ["203.0.113.7:80", "203.0.113.7:443", "[::ffff:203.0.113.7]:80", "[2606:4700:abcd::5]:80"] {
            assert!(filter_external(vec![a(s)], &local).is_empty(), "{s} is a local address");
        }
        assert_eq!(filter_external(vec![a("203.0.113.8:80"), a("[2606:4700:abcd::6]:80")], &local).len(), 2);
        // the mapped form in the LIST also matches the plain address
        let mapped: Vec<LocalNet> = vec![LocalNet::from("::ffff:198.51.100.9".parse::<IpAddr>().unwrap())];
        assert!(filter_external(vec![a("198.51.100.9:80")], &mapped).is_empty());
        // injected list through connect_external: a literal local address is refused before any connection
        let l = LocalAddrs::with_source(Box::new(|| vec![LocalNet::from("203.0.113.7".parse::<IpAddr>().unwrap())]));
        assert_eq!(connect_external("203.0.113.7", 80, &l).err().as_deref(), Some(REFUSED_PRIVATE));
    }

    #[test]
    fn the_local_address_list_is_refreshed_at_most_every_30_seconds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = calls.clone();
        let l = LocalAddrs::with_source(Box::new(move || {
            c2.fetch_add(1, Ordering::SeqCst);
            vec![LocalNet::from("203.0.113.7".parse::<IpAddr>().unwrap())]
        }));
        let t0 = Instant::now();
        assert_eq!(l.get_at(t0).len(), 1);
        assert_eq!(l.get_at(t0 + Duration::from_secs(10)).len(), 1);
        assert_eq!(l.get_at(t0 + Duration::from_secs(29)).len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        l.get_at(t0 + Duration::from_secs(31));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        l.get_at(t0 + Duration::from_secs(40));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_system_enumeration_finds_the_loopback_adapter_addresses() {
        let all = enumerate_local_addresses();
        assert!(all.iter().any(|a| a.addr.is_loopback()), "{all:?}");
    }

    fn net(s: &str, prefix: u8) -> LocalNet {
        LocalNet { addr: s.parse().unwrap(), prefix }
    }

    #[test]
    fn local_net_contains_the_prefix_only() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v6 = net("2606:4700:1:2::10", 64);
        assert!(v6.contains(ip("2606:4700:1:2::99")));
        assert!(v6.contains(ip("2606:4700:1:2:ffff:ffff:ffff:ffff")));
        assert!(!v6.contains(ip("2606:4700:1:3::99")));
        let v4 = net("203.0.113.5", 24);
        assert!(v4.contains(ip("203.0.113.77")));
        assert!(v4.contains(ip("::ffff:203.0.113.77")));
        assert!(!v4.contains(ip("203.0.114.77")));
        assert!(!v4.contains(ip("2606:4700:1:2::99")));
        assert!(!v6.contains(ip("203.0.113.5")));
        let exact4 = net("203.0.113.5", 32);
        assert!(exact4.contains(ip("203.0.113.5")) && !exact4.contains(ip("203.0.113.6")));
        let exact6 = net("2606:4700:1:2::10", 128);
        assert!(exact6.contains(ip("2606:4700:1:2::10")) && !exact6.contains(ip("2606:4700:1:2::11")));
        assert!(LocalNet::from(ip("::ffff:203.0.113.5")).contains(ip("203.0.113.5")));
        assert_eq!(LocalNet::from(ip("203.0.113.5")).prefix, 32);
        assert_eq!(LocalNet::from(ip("2606:4700::1")).prefix, 128);
    }

    #[test]
    fn too_broad_prefixes_fall_back_to_the_exact_address() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let v6: IpAddr = "2606:4700:1:2::10".parse().unwrap();
        assert_eq!(sane_prefix(v4, 8), 32);
        assert_eq!(sane_prefix(v4, 15), 32);
        assert_eq!(sane_prefix(v4, 16), 16);
        assert_eq!(sane_prefix(v4, 24), 24);
        assert_eq!(sane_prefix(v4, 0), 32);
        assert_eq!(sane_prefix(v6, 32), 128);
        assert_eq!(sane_prefix(v6, 47), 128);
        assert_eq!(sane_prefix(v6, 48), 48);
        assert_eq!(sane_prefix(v6, 64), 64);
        assert_eq!(sane_prefix(v6, 0), 128);
    }

    #[test]
    fn addresses_in_an_on_link_prefix_are_dropped() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let local = [net("2606:4700:1:2::10", 64)];
        assert!(filter_external(vec![a("[2606:4700:1:2::99]:80")], &local).is_empty());
        assert_eq!(filter_external(vec![a("[2606:4700:1:3::99]:80")], &local).len(), 1);
        let local = [net("203.0.113.5", 24)];
        assert!(filter_external(vec![a("203.0.113.77:80")], &local).is_empty());
        assert_eq!(filter_external(vec![a("198.51.100.7:80")], &local).len(), 1);
    }

    #[test]
    fn a_literal_lan_address_is_refused_before_any_connection() {
        for h in ["192.168.1.1", "10.1.2.3", "172.20.0.9", "169.254.1.1", "100.64.9.9", "[fd00::1]", "[::ffff:192.168.1.1]"] {
            assert_eq!(connect_external(h, 80, &LocalAddrs::with_source(Box::new(Vec::new))).err().as_deref(), Some(REFUSED_PRIVATE), "{h}");
        }
    }

    #[test]
    fn authority_parsing() {
        assert_eq!(parse_authority("a.b:81", Some(80)), Ok(("a.b".into(), 81)));
        assert_eq!(parse_authority("a.b", Some(80)), Ok(("a.b".into(), 80)));
        assert_eq!(parse_authority("[::1]:7", None), Ok(("[::1]".into(), 7)));
        assert_eq!(parse_authority("[::1]", Some(80)), Ok(("[::1]".into(), 80)));
        assert!(parse_authority("a.b", None).is_err());
        assert!(parse_authority("::1:7", None).is_err());
        assert!(parse_authority("u@a.b:7", None).is_err());
        assert!(parse_authority("a.b:0", None).is_err());
        assert!(parse_authority("a.b:99999", None).is_err());
        assert!(parse_authority("a.b:7x", None).is_err());
    }

    #[test]
    fn ownership_needs_every_listener_in_the_job() {
        let row = |v4, v6, pid| Row { v4, v6, pid };
        assert!(judge_owner(&[], &[1]).is_err());
        assert_eq!(judge_owner(&[row(true, false, 1)], &[1, 2]), Ok(Owner { v4: true, v6: false }));
        assert_eq!(
            judge_owner(&[row(true, true, 1), row(false, true, 2)], &[1, 2]),
            Ok(Owner { v4: true, v6: true })
        );
        assert!(judge_owner(&[row(true, false, 1), row(true, false, 9)], &[1, 2]).is_err());
    }

    #[test]
    fn a_real_host_listener_is_not_owned_by_any_job_pid() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let rows = listeners(port).unwrap();
        assert!(!rows.is_empty() && rows.iter().all(|r| r.pid == std::process::id() && r.v4));
        assert!(judge_owner(&rows, &[1, 2, 3]).is_err());
        assert!(judge_owner(&rows, &[std::process::id()]).is_ok());
    }

    const CSP: &str = "Content-Security-Policy: default-src 'self'; frame-ancestors 'self' http://localhost:*; img-src *";

    fn head(lines: &[&str]) -> Vec<u8> {
        let mut s = String::from("HTTP/1.1 200 OK\r\n");
        for l in lines {
            s.push_str(l);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }

    fn o() -> Vec<String> {
        h23_origins(47613)
    }

    #[test]
    fn h23_appends_to_frame_ancestors_only_and_keeps_everything_else() {
        let h = head(&["Server: x", CSP, "Content-Length: 5", "Set-Cookie: a=b"]);
        let (out, changed) = extend_frame_ancestors(&h, &o());
        assert!(changed);
        let want = head(&[
            "Server: x",
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'self' http://localhost:* https://*.vscode-cdn.net http://127.0.0.1:47613; img-src *",
            "Content-Length: 5",
            "Set-Cookie: a=b",
        ]);
        assert_eq!(String::from_utf8(out).unwrap(), String::from_utf8(want).unwrap());
    }

    #[test]
    fn h23_adds_once_and_never_duplicates() {
        let h = head(&[CSP]);
        let (once, _) = extend_frame_ancestors(&h, &o());
        let (twice, changed) = extend_frame_ancestors(&once, &o());
        assert!(!changed);
        assert_eq!(once, twice);
        // one origin already present: only the other one is added
        let h = head(&["content-security-policy: frame-ancestors https://*.vscode-cdn.net"]);
        let (out, changed) = extend_frame_ancestors(&h, &o());
        assert!(changed);
        let t = String::from_utf8(out).unwrap();
        assert_eq!(t.matches("https://*.vscode-cdn.net").count(), 1);
        assert!(t.contains("frame-ancestors https://*.vscode-cdn.net http://127.0.0.1:47613\r\n"), "{t}");
    }

    #[test]
    fn h23_leaves_responses_without_the_directive_unchanged() {
        let none = head(&["Server: x"]);
        assert_eq!(extend_frame_ancestors(&none, &o()), (none.clone(), false));
        let no_fa = head(&["Content-Security-Policy: default-src 'self'; img-src *"]);
        assert_eq!(extend_frame_ancestors(&no_fa, &o()), (no_fa.clone(), false));
        // a directive that merely mentions the word elsewhere
        let other = head(&["X-Note: frame-ancestors 'self'", "Content-Security-Policy-Report-Only: frame-ancestors 'self'"]);
        assert_eq!(extend_frame_ancestors(&other, &o()), (other.clone(), false));
        // 'none' is never loosened
        let n = head(&["Content-Security-Policy: frame-ancestors 'none'"]);
        assert_eq!(extend_frame_ancestors(&n, &o()), (n.clone(), false));
    }

    #[test]
    fn h23_extends_each_policy_of_a_multi_policy_header_and_keeps_case() {
        let h = head(&["CONTENT-SECURITY-POLICY: Frame-Ancestors 'self', frame-ancestors 'self' http://a"]);
        let (out, changed) = extend_frame_ancestors(&h, &o());
        assert!(changed);
        let t = String::from_utf8(out).unwrap();
        assert!(t.contains("CONTENT-SECURITY-POLICY: Frame-Ancestors 'self' https://*.vscode-cdn.net http://127.0.0.1:47613, frame-ancestors 'self' http://a https://*.vscode-cdn.net http://127.0.0.1:47613"), "{t}");
    }

    #[test]
    fn origin_form_head_drops_proxy_headers_and_forces_close() {
        let h = parse_head(
            b"GET http://127.0.0.1:5000/a?x=1 HTTP/1.1\r\nHost: 127.0.0.1:5000\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        let s = String::from_utf8(origin_form_head(&h, "/a?x=1", "127.0.0.1:5000")).unwrap();
        assert_eq!(s, "GET /a?x=1 HTTP/1.1\r\nHost: 127.0.0.1:5000\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    }

    // ------------------------------------------------------------ one request per connection

    use std::io::Read;

    #[test]
    fn the_final_response_head_always_closes_the_connection() {
        let h = b"HTTP/1.1 200 OK\r\nConnection: keep-alive, X-A\r\nKEEP-ALIVE: timeout=60\r\nProxy-Connection : keep-alive\r\nX-Connection: stays\r\nContent-Length: 5\r\n\r\n";
        let s = String::from_utf8(close_response_head(h)).unwrap();
        assert_eq!(s, "HTTP/1.1 200 OK\r\nX-Connection: stays\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
        assert_eq!(response_body_len(h, "GET", 200), Some(5));
        assert_eq!(response_body_len(h, "HEAD", 200), Some(0));
        assert_eq!(response_body_len(b"HTTP/1.1 304 X\r\nContent-Length: 9\r\n\r\n", "GET", 304), Some(0));
        assert_eq!(response_body_len(b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n", "GET", 200), None);
        assert_eq!(response_body_len(b"HTTP/1.1 200 X\r\nContent-Length: 9\r\nContent-Length: 8\r\n\r\n", "GET", 200), None);
        assert_eq!(response_body_len(b"HTTP/1.1 200 X\r\n\r\n", "GET", 200), None);
    }

    #[test]
    fn ambiguous_request_framing_is_refused() {
        let r = |s: &str, extra: usize| request_framing(&parse_head(s.as_bytes()).unwrap(), extra);
        assert_eq!(r("GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n", 0), Ok(Some(0)));
        assert_eq!(r("POST http://a/ HTTP/1.1\r\nContent-Length: 4\r\n\r\n", 4), Ok(Some(4)));
        assert_eq!(r("POST http://a/ HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n", 9), Ok(None));
        let ws = "GET http://a/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(r(ws, 0), Ok(Some(0)));
        for (req, extra, why) in [
            ("POST http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n", 0, "together"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n", 0, "repeated"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n", 0, "repeated"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: +4\r\n\r\n", 0, "unparsable"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: 4, 4\r\n\r\n", 0, "unparsable"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: \r\n\r\n", 0, "unparsable"),
            ("POST http://a/ HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n", 0, "unparsable"),
            ("POST http://a/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 0, "unsupported"),
            ("POST http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "unsupported"),
            (ws, 1, "upgrade"),
        ] {
            let e = r(req, extra).unwrap_err();
            assert!(e.contains(why), "{req:?}: {e}");
        }
    }

    /// A sandbox server that answers at once and then stops reading cannot hang the
    /// connection thread while the client is still uploading a large body.
    #[test]
    fn a_server_that_stops_reading_does_not_hang_the_exchange() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT};
        let path = format!(r"\\.\pipe\code-sbx-test-m1-stall-{}", std::process::id());
        let w = crate::to_wide(&path);
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | 0x0008_0000,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(h as isize, -1);
        let server = unsafe { Pipe::from_raw(h) }.unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let d2 = done.clone();
        let srv = std::thread::spawn(move || {
            assert!(server.connect());
            let mut b = [0u8; 1024];
            let _ = server.read(&mut b, Some(Duration::from_secs(10)));
            server.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            // never reads again
            while !d2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut c, proxy) = proxy_once(move || Pipe::open(&path).unwrap(), false);
        c.write_all(b"POST http://example.test/a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100000000\r\n\r\n").unwrap();
        let mut c2 = c.try_clone().unwrap();
        let uploader = std::thread::spawn(move || {
            let chunk = vec![b'u'; 64 * 1024];
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(20) && c2.write_all(&chunk).is_ok() {}
        });
        let t0 = Instant::now();
        let (o, _) = proxy.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(10), "the exchange ended: {:?}", t0.elapsed());
        assert_eq!(o, Outcome::Closed("response complete".into()));
        drop(c);
        done.store(true, Ordering::SeqCst);
        uploader.join().unwrap();
        srv.join().unwrap();
    }

    /// The proxy side of one connection: reads the client's head and runs `http_exchange` against
    /// the upstream `up()` returns. Returns (client socket, proxy thread).
    fn proxy_once<U: Upstream + Send + 'static>(
        up: impl FnOnce() -> U + Send + 'static,
        h23: bool,
    ) -> (TcpStream, std::thread::JoinHandle<(Outcome, Vec<String>)>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let t = std::thread::spawn(move || {
            let (mut tcp, _) = l.accept().unwrap();
            let (head, extra) = read_head(&mut tcp).unwrap();
            let h = parse_head(&head).unwrap();
            let body = request_framing(&h, extra.len()).unwrap();
            let req = origin_form_head(&h, "/a", "example.test");
            let log = NetLog::new(None);
            let origins = h23_origins(47613);
            let upstream = up();
            let o = http_exchange(&tcp, &upstream, &h, body, &req, &extra, h23.then_some((5000, origins.as_slice())), &log);
            drop(tcp);
            (o, log.recent())
        });
        client.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        (client, t)
    }

    /// Reads until `n` body bytes after the head arrived; returns (head, body).
    fn read_response(c: &mut TcpStream, n: usize) -> (String, Vec<u8>) {
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(p) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                if all.len() >= p + 4 + n {
                    let body = all.split_off(p + 4);
                    return (String::from_utf8_lossy(&all).into_owned(), body);
                }
            }
            let k = c.read(&mut buf).expect("response");
            assert!(k > 0, "connection closed early: {:?}", String::from_utf8_lossy(&all));
            all.extend_from_slice(&buf[..k]);
        }
    }

    /// A hostile upstream: keep-alive answer plus a smuggled second response, connection kept open
    /// until the proxy ends it. Records every byte it received.
    const HOSTILE: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";

    fn serve_hostile(mut read: impl FnMut(&mut [u8]) -> usize, mut write: impl FnMut(&[u8])) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let mut answered = false;
        loop {
            let n = read(&mut buf);
            if n == 0 {
                return got;
            }
            got.extend_from_slice(&buf[..n]);
            if !answered && got.windows(4).any(|w| w == b"\r\n\r\n") {
                write(HOSTILE);
                answered = true;
            }
        }
    }

    fn hostile_tcp() -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let (mut r, mut w) = (&s, &s);
            serve_hostile(|b| r.read(b).unwrap_or(0), |b| w.write_all(b).unwrap())
        });
        (port, t)
    }

    fn hostile_pipe() -> (String, std::thread::JoinHandle<Vec<u8>>) {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT};
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = format!(r"\\.\pipe\code-sbx-test-m1-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
        let w = crate::to_wide(&path);
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | 0x0008_0000,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                65536,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(h as isize, -1);
        let p = unsafe { Pipe::from_raw(h) }.unwrap();
        let t = std::thread::spawn(move || {
            assert!(p.connect());
            serve_hostile(
                |b| match p.read(b, Some(Duration::from_secs(20))) {
                    ReadRes::Data(n) => n,
                    _ => 0,
                },
                |b| p.write_all(b).unwrap(),
            )
        });
        (path, t)
    }

    const REQ1: &str = "GET http://example.test/a HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n";
    const REQ2: &str = "GET http://other.test/b HTTP/1.1\r\nHost: other.test\r\nProxy-Authorization: Basic c2VjcmV0\r\nCookie: other=1\r\n\r\n";

    fn check_one_request(mut c: TcpStream, proxy: std::thread::JoinHandle<(Outcome, Vec<String>)>, upstream: std::thread::JoinHandle<Vec<u8>>) -> Vec<String> {
        c.write_all(REQ1.as_bytes()).unwrap();
        let (head, body) = read_response(&mut c, 5);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.ends_with("Connection: close\r\n\r\n"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("keep-alive"), "{head}");
        assert_eq!(&body[..5], b"hello");
        // the client tries a second request on the same socket (the window would not after `close`)
        let _ = c.write_all(REQ2.as_bytes());
        let mut rest = body[5..].to_vec();
        let t0 = Instant::now();
        let mut buf = [0u8; 4096];
        loop {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => rest.extend_from_slice(&buf[..n]),
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "the proxy ended the connection");
        assert!(rest.is_empty(), "nothing after the declared body: {:?}", String::from_utf8_lossy(&rest));
        let (o, log) = proxy.join().unwrap();
        assert_eq!(o, Outcome::Closed("response complete".into()));
        let got = String::from_utf8_lossy(&upstream.join().unwrap()).into_owned();
        assert_eq!(got, "GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", "only the first request, rewritten");
        assert!(!got.to_ascii_lowercase().contains("proxy-authorization") && !got.contains("other.test"), "{got}");
        log
    }

    #[test]
    fn direct_a_second_request_never_reaches_a_keep_alive_upstream() {
        let (port, upstream) = hostile_tcp();
        let (c, proxy) = proxy_once(
            move || {
                let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_read_timeout(Some(TICK)).unwrap();
                s
            },
            false,
        );
        check_one_request(c, proxy, upstream);
    }

    #[test]
    fn relay_a_second_request_never_reaches_a_keep_alive_sandbox_server() {
        let (path, upstream) = hostile_pipe();
        let (c, proxy) = proxy_once(move || Pipe::open(&path).unwrap(), true);
        let log = check_one_request(c, proxy, upstream);
        assert!(log.iter().any(|l| l.contains("H23 port=5000 extended: no")), "{log:?}");
    }

    #[test]
    fn a_pipelined_second_request_after_a_body_is_dropped() {
        let (port, upstream) = hostile_tcp();
        let (mut c, proxy) = proxy_once(
            move || {
                let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_read_timeout(Some(TICK)).unwrap();
                s
            },
            false,
        );
        let post = "POST http://example.test/a HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: Basic c2VjcmV0\r\nContent-Length: 4\r\n\r\nabcd";
        c.write_all(format!("{post}{REQ2}").as_bytes()).unwrap();
        let (head, body) = read_response(&mut c, 5);
        assert!(head.ends_with("Connection: close\r\n\r\n"), "{head}");
        assert_eq!(&body[..5], b"hello");
        drop(c);
        let (o, _) = proxy.join().unwrap();
        assert!(matches!(o, Outcome::Closed(_)), "{o:?}");
        let got = String::from_utf8_lossy(&upstream.join().unwrap()).into_owned();
        assert_eq!(got, "POST /a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd");
    }

    #[test]
    fn a_101_without_an_upgrade_request_is_refused() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let up = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
            let _ = s.read(&mut b);
        });
        let (mut c, proxy) = proxy_once(
            move || {
                let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_read_timeout(Some(TICK)).unwrap();
                s
            },
            false,
        );
        c.write_all(REQ1.as_bytes()).unwrap();
        let (o, _) = proxy.join().unwrap();
        assert_eq!(o, Outcome::Fail(502, "101 to a request without an upgrade".into()));
        let mut rest = Vec::new();
        let _ = c.read_to_end(&mut rest);
        assert!(!String::from_utf8_lossy(&rest).contains("101"), "the 101 never reached the client");
        up.join().unwrap();
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::bridge::{Bridge, read_last_port};
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET};
    use crate::drive;
    use crate::env_host_tests::project_tmp;
    use crate::ide_server::IdeServer;
    use crate::join_win32_args;
    use crate::relay::Relay;
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::io::Read;
    use std::path::{Path, PathBuf};

    struct TmpGuard(PathBuf);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn bin_exe() -> PathBuf {
        let p = root().join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    /// Send `req` to 127.0.0.1:`port` and read until EOF (or `head_only`: until the head is complete).
    /// Returns (status, head text, body text).
    fn raw(port: u16, req: &str, head_only: bool) -> (u16, String, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            if head_only && buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            match s.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        (status, head.to_string(), body.to_string())
    }

    /// `Proxy-Authorization` header line the helpers add (the per-launch credential of the tunnel under test).
    static AUTH_LINE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

    fn auth_line() -> String {
        AUTH_LINE.lock().unwrap().clone()
    }

    fn get_via_proxy(proxy: u16, host_port: &str, path: &str) -> (u16, String, String) {
        raw(
            proxy,
            &format!("GET http://{host_port}{path} HTTP/1.1\r\nHost: {host_port}\r\n{}Connection: close\r\n\r\n", auth_line()),
            false,
        )
    }

    fn connect_via_proxy(proxy: u16, host_port: &str) -> (u16, String, String) {
        raw(proxy, &format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n{}\r\n", auth_line()), true)
    }

    fn open_ports_in_range() -> Vec<u16> {
        (crate::bridge::IDE_PORT_FIRST..=crate::bridge::IDE_PORT_LAST)
            .filter(|p| {
                TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], *p)), Duration::from_millis(150)).is_ok()
            })
            .collect()
    }

    fn port_closed(p: u16) -> bool {
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], p)), Duration::from_millis(500)).is_err()
    }

    #[test]
    #[ignore = "host: bridge"]
    fn host_bridge_and_tunnel_enforce_the_rules_and_tear_down_clean() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file(), "offline cache incomplete");
        let top = project_tmp("m009-bridge");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        let ports_before = open_ports_in_range();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let mut server = IdeServer::start(&session, &dist).expect("server start");
        let mut relay = Relay::start(&session, &dist).expect("relay start");
        let log = NetLog::new(Some(&top.join("net.log")));
        let token = server.token().to_string();
        let bridge = Bridge::start(&dist.join("data"), server.host_pipe_path().to_string(), token.clone(), log.clone(), Some(session.job.clone()))
            .expect("bridge");
        let ide = bridge.port();
        assert!((crate::bridge::IDE_PORT_FIRST..=crate::bridge::IDE_PORT_LAST).contains(&ide));
        assert_eq!(read_last_port(&dist.join("data")), Some(ide));
        let mut tunnel =
            Tunnel::start(session.job.clone(), relay.host_pipe_path().to_string(), ide, TunnelConfig::default(), log.clone())
                .expect("tunnel");
        let proxy = tunnel.port();
        assert_ne!(proxy, ide);
        println!("ide port {ide}, proxy port {proxy}");
        let secret = tunnel.password().to_string();
        let good_auth = format!("Proxy-Authorization: {}\r\n", tunnel.auth_value());
        *AUTH_LINE.lock().unwrap() = good_auth.clone();

        // (a) bridge: token on every request
        let get = |path: &str, extra: &str| {
            raw(ide, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{ide}\r\n{extra}Connection: close\r\n\r\n"), false)
        };
        let (none, _, _) = get("/", "");
        let (bad, _, bad_body) = get("/?tkn=0000000000000000", "");
        assert_eq!((none, bad), (403, 403));
        assert!(!bad_body.contains("workbench"));
        let (good, _, _) = get(&format!("/?tkn={token}"), "");
        assert!((200..400).contains(&good), "right token: HTTP {good}");
        let (cookie, _, _) = get("/", &format!("Cookie: vscode-tkn={token}\r\n"));
        assert!((200..400).contains(&cookie), "cookie: HTTP {cookie}");
        let (bad_cookie, _, _) = get("/", "Cookie: vscode-tkn=wrong\r\n");
        assert_eq!(bad_cookie, 403);
        let ws = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
        let ws_req = |q: &str| format!("GET /{q} HTTP/1.1\r\nHost: 127.0.0.1:{ide}\r\n{ws}\r\n");
        let (ws_none, _, _) = raw(ide, &ws_req("?reconnectionToken=a&reconnection=false"), true);
        assert_eq!(ws_none, 403, "websocket upgrade without a token is refused");
        let (ws_ok, _, _) = raw(ide, &ws_req(&format!("?tkn={token}&reconnectionToken=a&reconnection=false")), true);
        assert_ne!(ws_ok, 403, "websocket upgrade with the token is forwarded");
        println!("bridge: none {none}, wrong {bad}, token {good}, cookie {cookie}, ws none {ws_none}, ws token {ws_ok}");

        // (b) a tiny node http server inside the sandbox; CSP with frame-ancestors
        let js = r#"const s=require('http').createServer((q,r)=>{r.setHeader('Content-Security-Policy',"default-src 'none'; frame-ancestors 'self' http://localhost:*");r.setHeader('X-Keep','1');r.end('hello-from-sandbox')});s.listen(0,'127.0.0.1',()=>console.log('PORT='+s.address().port))"#;
        let node_exe = dist.join("tools").join("node").join("node.exe");
        let web = session
            .spawn_background(
                &node_exe,
                &join_win32_args(&["node.exe", "-e", js]),
                Path::new(&session.drive_root),
                &[],
            )
            .expect("spawn node http server");
        let until = Instant::now() + Duration::from_secs(30);
        let sport: u16 = loop {
            let out = web.output_text();
            if let Some(p) = out.split("PORT=").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|r| r.parse().ok()) {
                break p;
            }
            assert!(web.exit_code().is_none() && Instant::now() < until, "node http server did not start: {out}");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(session.job.live_pids().unwrap().contains(&web.pid));
        let (st_b, head_b, body_b) = get_via_proxy(proxy, &format!("127.0.0.1:{sport}"), "/page?secret=1");
        println!("job-owned port {sport} via the proxy: HTTP {st_b}\n{head_b}");
        assert_eq!(st_b, 200, "{head_b}");
        assert_eq!(body_b, "hello-from-sandbox");
        assert!(
            head_b.contains(&format!(
                "frame-ancestors 'self' http://localhost:* https://*.vscode-cdn.net http://127.0.0.1:{ide}"
            )),
            "{head_b}"
        );
        assert!(head_b.contains("default-src 'none';"), "{head_b}");
        assert!(head_b.contains("X-Keep: 1"), "{head_b}");
        // localhost spelling works too, and CONNECT carries bytes without any rewriting
        let (st_l, _, _) = get_via_proxy(proxy, &format!("localhost:{sport}"), "/");
        assert_eq!(st_l, 200);
        let mut c = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{sport} HTTP/1.1\r\nHost: x\r\n{good_auth}\r\n").as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut tmp = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.read(&mut tmp).unwrap();
            assert!(n > 0, "CONNECT answer");
            got.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200"));
        c.write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{sport}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut all = Vec::new();
        let _ = c.read_to_end(&mut all);
        let t = String::from_utf8_lossy(&all);
        assert!(t.contains("hello-from-sandbox") && !t.contains("vscode-cdn.net"), "{t}");

        // (c) a listener of the TEST on the host loopback is never reached
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let hp = l.local_addr().unwrap().port();
        for spelling in [format!("127.0.0.1:{hp}"), format!("localhost:{hp}")] {
            assert_eq!(get_via_proxy(proxy, &spelling, "/").0, 403, "{spelling}");
            assert_eq!(connect_via_proxy(proxy, &spelling).0, 403, "{spelling}");
        }
        // neither is the bridge itself, nor odd loopback spellings
        assert_eq!(get_via_proxy(proxy, &format!("127.0.0.1:{ide}"), "/").0, 403);
        assert_eq!(get_via_proxy(proxy, &format!("127.0.0.2:{hp}"), "/").0, 403);
        assert_eq!(get_via_proxy(proxy, &format!("[::1]:{hp}"), "/").0, 403);
        assert!(
            matches!(l.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the host listener must never see a connection"
        );

        // (d) the real vscode-cdn.net is refused before any outbound connection
        assert_eq!(get_via_proxy(proxy, "x.vscode-cdn.net", "/").0, 403);
        assert_eq!(connect_via_proxy(proxy, "x.vscode-cdn.net:443").0, 403);
        let lines = log.recent();
        assert!(lines.iter().any(|l| l.contains("x.vscode-cdn.net") && l.contains("deny")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("allow direct")), "no outbound connection was allowed: {lines:?}");
        assert!(lines.iter().any(|l| l.contains(&format!("H23 port={sport} extended: yes"))), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains(&token)), "the token must never be logged");
        assert!(!lines.iter().any(|l| l.contains("secret=1")), "queries must never be logged");
        assert!(!lines.iter().any(|l| l.contains(&secret) || l.contains(&tunnel.auth_value())), "the proxy credential must never be logged");

        // (d2) F1: LAN, link-local, CGNAT and unique-local targets are refused after resolution, any port, any
        // method (CONNECT and plain HTTP); the log names the host and the reason
        for t in ["192.168.1.1:80", "10.0.0.1:8080", "172.16.5.5:443", "169.254.169.254:80", "100.64.0.1:80", "[fd00::1]:80", "[fe80::1]:80", "[::ffff:192.168.1.1]:80"] {
            assert_eq!(get_via_proxy(proxy, t, "/").0, 403, "GET {t}");
            assert_eq!(connect_via_proxy(proxy, t).0, 403, "CONNECT {t}");
        }
        let lines = log.recent();
        assert!(lines.iter().any(|l| l.contains("192.168.1.1") && l.contains("refused: private address")), "{lines:?}");

        // (d3) F5: no credential, a wrong one or another scheme = 407 and nothing is reached
        let anon = |req: String| raw(proxy, &req, false);
        let (s1, h1, b1) = anon(format!("GET http://127.0.0.1:{sport}/ HTTP/1.1\r\nHost: 127.0.0.1:{sport}\r\nConnection: close\r\n\r\n"));
        assert_eq!(s1, 407, "{h1}");
        assert!(h1.contains("Proxy-Authenticate: Basic realm=\"code-sbx\""), "{h1}");
        assert!(!b1.contains("hello-from-sandbox"), "a request without the credential reached the sandbox server");
        let (s2, _, _) = anon(format!("CONNECT 127.0.0.1:{sport} HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert_eq!(s2, 407);
        let (s3, _, b3) = anon(format!("GET http://127.0.0.1:{sport}/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: close\r\n\r\n"));
        assert_eq!(s3, 407);
        assert!(!b3.contains("hello-from-sandbox"));
        let (s4, _, _) = anon(format!("GET http://127.0.0.1:{sport}/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer {secret}\r\nConnection: close\r\n\r\n"));
        assert_eq!(s4, 407, "only the Basic scheme with the exact credential is accepted");
        let (s5, _, _) = anon("GET http://sbx-noauth.invalid/ HTTP/1.1\r\nHost: sbx-noauth.invalid\r\nConnection: close\r\n\r\n".to_string());
        assert_eq!(s5, 407);
        let lines = log.recent();
        assert!(lines.iter().any(|l| l.contains("407 proxy credential missing")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("sbx-noauth")), "an unauthenticated request must not even be decided: {lines:?}");
        assert!(!lines.iter().any(|l| l.contains(&secret)), "the proxy credential must never be logged");

        // (e) teardown: ports closed, byte-identical host
        tunnel.stop();
        drop(bridge);
        assert!(port_closed(proxy) && port_closed(ide), "bridge and proxy ports closed");
        web.terminate_and_wait(5).expect("stop web");
        println!("{}", relay.stop().expect("stop relay"));
        println!("{}", server.stop().expect("stop server"));
        drop(relay);
        drop(server);
        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);

        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none());
        assert_eq!(drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
        assert_eq!(open_ports_in_range(), ports_before, "no listener left on 47613-47699");
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
    }
}
