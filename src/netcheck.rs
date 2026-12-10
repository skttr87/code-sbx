//! Launch self-check of the network layer (M012 Step 1A), run INSIDE the sandbox like the isolation probe: the
//! hidden `code-sbx __netcheck <proxy port> <proxy|product>` subcommand of the staged exe prints one
//! `CODESBX_NETCHECK` line, and the host judges it (fail closed: a missing or odd line is a failed check).
//!
//! It checks four things and makes no outbound network call:
//! 1. `env`: the proxy variables of the session are set for this process;
//! 2. `proxy`: the in-sandbox proxy accepts a connection on 127.0.0.1;
//! 3. `refused`: a CONNECT to one private literal ([`PRIVATE_TARGET`]) is answered 403 by the broker (the host
//!    additionally requires that the broker opened no outbound socket for it);
//! 4. `direct` (Proxy mode only): a direct connect to a public literal does not open: WSAEACCES 10013, or 10051 /
//!    10065 when there is no IPv4 route at all (offline use stays possible; see [`direct_not_open`]). The
//!    literal is a documentation address ([`DIRECT_TARGET`], 192.0.2.0/24, never routed): Windows treats it as
//!    "Internet" like any public address, and if the token were wrong the attempt would go nowhere instead of to a
//!    real host.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::launch_check::CheckItem;
use crate::netmode::NetMode;

pub const NETCHECK_ARG: &str = "__netcheck";
pub const PREFIX: &str = "CODESBX_NETCHECK";
pub const VERSION: &str = "v1";
pub const PRIVATE_TARGET: &str = "10.0.0.1:443";
pub const DIRECT_TARGET: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
const WSAEACCES: i32 = 10013;
const WSAENETUNREACH: i32 = 10051;
const WSAEHOSTUNREACH: i32 = 10065;
const NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// The proxy variables every sandbox process gets, for `proxy_url` = `http://127.0.0.1:<port>`.
pub fn proxy_env(proxy_url: &str) -> Vec<(&'static str, String)> {
    vec![
        ("HTTPS_PROXY", proxy_url.to_string()),
        ("HTTP_PROXY", proxy_url.to_string()),
        ("https_proxy", proxy_url.to_string()),
        ("http_proxy", proxy_url.to_string()),
        ("NO_PROXY", NO_PROXY.to_string()),
        ("no_proxy", NO_PROXY.to_string()),
        ("NODE_USE_ENV_PROXY", "1".to_string()),
    ]
}

/// PowerShell 5.1 ignores the proxy variables (its web cmdlets use `[WebRequest]::DefaultWebProxy`, which comes from
/// the user's IE settings). Inside the AppContainer there is no per-user profile to put a default in (the known
/// folders are empty, `$PROFILE.CurrentUserAllHosts` is not set, only the read-only `$PSHOME\profile.ps1` exists),
/// so the product puts this single-line prelude in front of the PowerShell it starts itself (`code-sbx shell`,
/// the `sbx-shell` MCP tool). It does nothing without `HTTP_PROXY` and never fails the script.
pub const PS_PROXY_PRELUDE: &str = "try{if($env:HTTP_PROXY){[System.Net.WebRequest]::DefaultWebProxy=New-Object System.Net.WebProxy($env:HTTP_PROXY,$true,@('localhost','127\\.0\\.0\\.1','\\[::1\\]'))}}catch{};";

pub fn proxy_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

fn env_ok(port: u16) -> bool {
    proxy_env(&proxy_url(port)).iter().all(|(k, v)| std::env::var(k).is_ok_and(|x| x == *v))
}

fn proxy_answer(port: u16) -> (String, String) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut c = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(c) => c,
        Err(e) => return (format!("unreachable-{}", e.raw_os_error().unwrap_or(0)), "unreached".into()),
    };
    let _ = c.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!("CONNECT {PRIVATE_TARGET} HTTP/1.1\r\nHost: {PRIVATE_TARGET}\r\n\r\n");
    if c.write_all(req.as_bytes()).is_err() {
        return ("ok".into(), "write-failed".into());
    }
    let mut buf = [0u8; 256];
    let mut got = Vec::new();
    while !got.contains(&b'\n') && got.len() < 200 {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let line = String::from_utf8_lossy(&got);
    let status = line.split_whitespace().nth(1).filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()));
    ("ok".into(), status.map_or_else(|| "no-answer".into(), str::to_string))
}

fn direct_result() -> String {
    match TcpStream::connect_timeout(&DIRECT_TARGET, Duration::from_secs(3)) {
        Ok(_) => "open".into(),
        Err(e) => match e.raw_os_error() {
            Some(n @ (WSAEACCES | WSAENETUNREACH | WSAEHOSTUNREACH)) => n.to_string(),
            Some(n) => format!("error-{n}"),
            None => format!("error-{:?}", e.kind()).to_ascii_lowercase(),
        },
    }
}

/// What a direct-connect result means in Proxy mode: `Some(name)` = the connect did not open (no packet left),
/// `None` = anything else. 10013 is the capability check; 10051 and 10065 are what Windows answers when there is no
/// IPv4 route at all (offline, airplane mode, IPv6-only), which keeps offline use (a local model server in the
/// sandbox) working. Success, a timeout and 10061 (refused) mean a packet could leave, so they fail.
pub fn direct_not_open(direct: &str) -> Option<&'static str> {
    match direct {
        "10013" => Some("access denied 10013"),
        "10051" => Some("network unreachable 10051 (no route)"),
        "10065" => Some("host unreachable 10065 (no route)"),
        _ => None,
    }
}

pub fn format_line(env: bool, proxy: &str, refused: &str, direct: &str) -> String {
    format!("{PREFIX} {VERSION} env={} proxy={proxy} refused={refused} direct={direct}", if env { "ok" } else { "missing" })
}

/// The `__netcheck` entry point.
pub fn run(args: &[String]) -> i32 {
    let (Some(port), Some(mode)) = (args.first().and_then(|p| p.parse::<u16>().ok()), args.get(1)) else {
        eprintln!("usage: code-sbx {NETCHECK_ARG} <proxy port> <proxy|product>");
        return 2;
    };
    let env = env_ok(port);
    let (proxy, refused) = proxy_answer(port);
    let direct = if mode == "proxy" { direct_result() } else { "skipped".into() };
    println!("{}", format_line(env, &proxy, &refused, &direct));
    let direct_ok = if mode == "proxy" { direct_not_open(&direct).is_some() } else { direct == "skipped" };
    i32::from(!(env && proxy == "ok" && refused == "403" && direct_ok))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub env: String,
    pub proxy: String,
    pub refused: String,
    pub direct: String,
}

/// The report line out of the process output; `None` when it is missing, repeated or incomplete (fail closed).
pub fn parse_output(text: &str) -> Option<Report> {
    let mut lines = text.lines().filter_map(|l| l.trim().strip_prefix(PREFIX)).map(str::trim);
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let rest = line.strip_prefix(VERSION)?;
    let get = |k: &str| {
        let mut it = rest.split_whitespace().filter_map(|t| t.strip_prefix(k).and_then(|v| v.strip_prefix('=')));
        let v = it.next()?;
        it.next().is_none().then(|| v.to_string())
    };
    Some(Report { env: get("env")?, proxy: get("proxy")?, refused: get("refused")?, direct: get("direct")? })
}

fn item(name: &str, ok: bool, detail: String) -> CheckItem {
    CheckItem { name: name.into(), ok, detail }
}

/// The launch items for a report. `outbound_before_after` = the broker's outbound-connect counter before and after the
/// check: the private CONNECT must not have made it open any outbound socket.
pub fn judge(report: Option<&Report>, mode: NetMode, outbound_before_after: (u64, u64), exit_code: u32) -> Vec<CheckItem> {
    let Some(r) = report else {
        return vec![item("net.check", false, format!("no usable CODESBX_NETCHECK line (exit {exit_code})"))];
    };
    let mut v = vec![
        item("net.env", r.env == "ok", format!("proxy variables {}", r.env)),
        item("net.proxy_reachable", r.proxy == "ok", format!("proxy on 127.0.0.1: {}", r.proxy)),
        item("net.private_refused", r.refused == "403", format!("CONNECT {PRIVATE_TARGET} answered {}", r.refused)),
        item(
            "net.broker_no_outbound",
            outbound_before_after.0 == outbound_before_after.1,
            format!("broker outbound connects {} -> {}", outbound_before_after.0, outbound_before_after.1),
        ),
    ];
    match mode {
        NetMode::Proxy => {
            let not_open = direct_not_open(&r.direct);
            let detail = match not_open {
                Some(n) => format!("direct connect to a public literal did not open: {n}"),
                None => format!("direct connect to a public literal must fail with 10013, 10051 or 10065, got: {}", r.direct),
            };
            v.push(item("net.direct_blocked", not_open.is_some(), detail));
        }
        NetMode::Product => {
            v.push(item("net.direct_blocked", r.direct == "skipped", format!("no direct check in product-token mode: {}", r.direct)));
        }
    }
    let all_ok = v.iter().all(|i| i.ok);
    if exit_code != 0 && all_ok {
        v.push(item("net.exit_code", false, format!("exit {exit_code} with a clean result")));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> String {
        format!("noise\n{}\n", format_line(true, "ok", "403", "10013"))
    }

    #[test]
    fn the_line_round_trips_and_parsing_fails_closed() {
        let r = parse_output(&good()).expect("report");
        assert_eq!(r, Report { env: "ok".into(), proxy: "ok".into(), refused: "403".into(), direct: "10013".into() });
        assert!(parse_output("").is_none());
        assert!(parse_output("CODESBX_NETCHECK v1 env=ok proxy=ok refused=403").is_none(), "missing key");
        assert!(parse_output("CODESBX_NETCHECK v2 env=ok proxy=ok refused=403 direct=10013").is_none(), "other version");
        assert!(parse_output(&format!("{}{}", good(), good())).is_none(), "repeated line");
        assert!(parse_output("CODESBX_NETCHECK v1 env=ok env=ok proxy=ok refused=403 direct=skipped").is_none(), "repeated key");
    }

    fn rep(direct: &str, refused: &str) -> Report {
        Report { env: "ok".into(), proxy: "ok".into(), refused: refused.into(), direct: direct.into() }
    }

    fn failed(items: &[CheckItem]) -> Vec<&str> {
        items.iter().filter(|i| !i.ok).map(|i| i.name.as_str()).collect()
    }

    #[test]
    fn proxy_mode_needs_403_and_a_blocked_direct_connect() {
        assert!(failed(&judge(Some(&rep("10013", "403")), NetMode::Proxy, (0, 0), 0)).is_empty());
        assert_eq!(failed(&judge(Some(&rep("open", "403")), NetMode::Proxy, (0, 0), 1)), ["net.direct_blocked"]);
        assert_eq!(failed(&judge(Some(&rep("error-timedout", "403")), NetMode::Proxy, (0, 0), 1)), ["net.direct_blocked"]);
        assert_eq!(failed(&judge(Some(&rep("10013", "200")), NetMode::Proxy, (0, 0), 1)), ["net.private_refused"]);
        assert_eq!(failed(&judge(Some(&rep("10013", "403")), NetMode::Proxy, (3, 4), 0)), ["net.broker_no_outbound"]);
    }

    #[test]
    fn no_route_results_count_as_not_open_but_anything_that_could_leave_does_not() {
        for d in ["10013", "10051", "10065"] {
            assert!(direct_not_open(d).is_some(), "{d}");
            assert!(failed(&judge(Some(&rep(d, "403")), NetMode::Proxy, (0, 0), 0)).is_empty(), "{d}");
        }
        let detail = |d: &str| judge(Some(&rep(d, "403")), NetMode::Proxy, (0, 0), 1).iter().find(|i| i.name == "net.direct_blocked").unwrap().detail.clone();
        assert!(detail("10051").contains("10051"), "the result is named");
        for d in ["open", "error-10060", "error-10061", "error-timedout", "error-connectionrefused", "10048", "", "skipped"] {
            assert!(direct_not_open(d).is_none(), "{d}");
            assert_eq!(failed(&judge(Some(&rep(d, "403")), NetMode::Proxy, (0, 0), 1)), ["net.direct_blocked"], "{d}");
        }
    }

    #[test]
    fn product_mode_skips_the_direct_check_and_still_needs_the_rest() {
        assert!(failed(&judge(Some(&rep("skipped", "403")), NetMode::Product, (7, 7), 0)).is_empty());
        assert_eq!(failed(&judge(Some(&rep("10013", "403")), NetMode::Product, (0, 0), 0)), ["net.direct_blocked"]);
        let mut r = rep("skipped", "403");
        r.proxy = "unreachable-10061".into();
        assert_eq!(failed(&judge(Some(&r), NetMode::Product, (0, 0), 1)), ["net.proxy_reachable"]);
    }

    #[test]
    fn a_missing_report_and_a_dishonest_exit_code_fail() {
        assert_eq!(failed(&judge(None, NetMode::Proxy, (0, 0), 0)), ["net.check"]);
        assert_eq!(failed(&judge(Some(&rep("10013", "403")), NetMode::Proxy, (0, 0), 1)), ["net.exit_code"]);
    }

    #[test]
    fn the_session_proxy_variables() {
        let e = proxy_env(&proxy_url(4242));
        let get = |k: &str| e.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        for k in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
            assert_eq!(get(k), Some("http://127.0.0.1:4242"), "{k}");
        }
        for k in ["NO_PROXY", "no_proxy"] {
            assert_eq!(get(k), Some("localhost,127.0.0.1,::1"), "{k}");
        }
        assert_eq!(get("NODE_USE_ENV_PROXY"), Some("1"));
    }

    #[test]
    fn the_direct_target_is_a_documentation_address() {
        assert_eq!(DIRECT_TARGET.ip().to_string(), "192.0.2.1");
        assert!(!crate::tunnel::ip_not_public(DIRECT_TARGET.ip()), "it must count as a public (Internet) address for Windows and the filter");
    }
}
