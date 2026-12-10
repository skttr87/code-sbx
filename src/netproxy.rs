//! The in-sandbox proxy (M012 Step 1A): the hidden `code-sbx __netproxy <pipe path> <port>` subcommand, started as
//! a Session background process from the staged `tools\code-sbx-probe.exe` copy (like the relay).
//!
//! It listens on 127.0.0.1 only (port 0 = chosen by the OS, printed as `listening 127.0.0.1:<port>`), speaks HTTP
//! proxy (CONNECT and absolute-form `http://`), and forwards each request over ONE named-pipe connection to the
//! host broker (`netbroker.rs`), which does DNS, the address filter and the outbound connect. It never opens a
//! network socket to anything but the loopback clients. Plain-HTTP requests are rewritten to origin form with
//! `Connection: close` (one request per connection); https goes through CONNECT as a blind tunnel.
//!
//! Limits: head 32 KiB within 10 s, at most 256 concurrent client connections (`netutil::Acceptor`), 5 s to open
//! the pipe, 45 s for the broker's answer. It prints nothing per request. It ends by itself when the broker pipe
//! has been gone for a few seconds (session over); the job ends it otherwise.

use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use crate::netbroker::{AC_MASK, proto};
use crate::netutil::{Acceptor, Head, Pipe, ReadRes, bind_exclusive_loopback, parse_head, pump_tcp_pipe, read_head};
use crate::to_wide;
use crate::tunnel::parse_authority;

pub const NETPROXY_ARG: &str = "__netproxy";
/// Marker the host waits for in the proxy's output; the port follows.
pub const READY_MARK: &str = "listening 127.0.0.1:";
const ANSWER_WAIT: Duration = Duration::from_secs(45);
const PIPE_PREFIX: &str = r"\\.\pipe\codesbx-net-";
/// Consecutive checks (2 s apart) that must find the broker pipe gone before the proxy exits.
const GONE_CHECKS: u32 = 3;

/// A parsed proxy request.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// `CONNECT host:port`
    Connect { authority: String },
    /// `GET http://host[:port]/path ...`: the authority for the broker and the origin-form head to send upstream
    Http { authority: String, head: Vec<u8> },
}

/// Request headers that never go upstream (hop-by-hop or ours to set); `host` is rebuilt from the URL.
const DROP_HEADERS: [&str; 6] = ["host", "proxy-connection", "proxy-authorization", "connection", "keep-alive", "upgrade"];

fn authority_of(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

/// Classify a strict request head. `Err((status, message))` is the answer for the client.
pub fn classify(h: &Head) -> Result<Request, (u16, &'static str)> {
    if h.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(&h.target, None).map_err(|_| (400, "CONNECT needs host:port"))?;
        return Ok(Request::Connect { authority: authority_of(&host, port) });
    }
    let t = &h.target;
    if t.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        return Err((400, "use CONNECT for https"));
    }
    if t.len() < 8 || !t.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        return Err((400, "this is a proxy: only CONNECT and absolute-form http:// requests are served"));
    }
    if t.bytes().any(|c| c <= b' ' || c >= 0x7f) {
        return Err((400, "bad request target"));
    }
    let rest = &t[7..];
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(cut);
    let (host, port) = parse_authority(auth, Some(80)).map_err(|_| (400, "bad authority in the request target"))?;
    let path = match tail {
        "" => "/".to_string(),
        s if s.starts_with('?') => format!("/{s}"),
        s => s.split('#').next().unwrap_or("/").to_string(),
    };
    if h.headers.iter().any(|x| x.name == "content-length") && h.headers.iter().any(|x| x.name == "transfer-encoding") {
        return Err((400, "ambiguous request framing"));
    }
    // headers named by `Connection` are hop-by-hop too
    let conn: Vec<String> = h.connection_tokens();
    let mut out = format!("{} {path} HTTP/1.1\r\nHost: {auth}\r\n", h.method).into_bytes();
    for x in &h.headers {
        if DROP_HEADERS.contains(&x.name.as_str()) || conn.contains(&x.name) {
            continue;
        }
        out.extend_from_slice(x.raw.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(Request::Http { authority: authority_of(&host, port), head: out })
}

fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Bad Gateway",
    }
}

/// A short plain-text answer, then a brief drain so the client reads it instead of a reset.
fn reply(tcp: &mut TcpStream, code: u16, text: &str) {
    let body = format!("code-sbx network proxy: {text}\n");
    let resp = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        reason(code),
        body.len()
    );
    let _ = tcp.write_all(resp.as_bytes());
    let _ = tcp.shutdown(Shutdown::Write);
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
    let mut b = [0u8; 4096];
    let end = std::time::Instant::now() + Duration::from_secs(1);
    while std::time::Instant::now() < end {
        match std::io::Read::read(tcp, &mut b) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn handle(mut tcp: TcpStream, pipe_path: &str) {
    let (raw, extra) = match read_head(&mut tcp) {
        Ok(v) => v,
        Err(c) => return reply(&mut tcp, c, "bad or incomplete request head"),
    };
    let req = match parse_head(&raw).map_err(|_| (400, "malformed request")).and_then(|h| classify(&h)) {
        Ok(r) => r,
        Err((c, m)) => return reply(&mut tcp, c, m),
    };
    let (kind, authority, upstream_head) = match &req {
        Request::Connect { authority } => (proto::KIND_CONNECT, authority.as_str(), None),
        Request::Http { authority, head } => (proto::KIND_HTTP, authority.as_str(), Some(head.as_slice())),
    };
    let Some(frame) = proto::frame(kind, authority) else {
        return reply(&mut tcp, 400, "destination too long");
    };
    let pipe = match Pipe::open_access(pipe_path, Some(AC_MASK)) {
        Ok(p) => p,
        Err(e) => return reply(&mut tcp, 502, &format!("the network broker is not reachable ({e})")),
    };
    if pipe.write_all(&frame).is_err() {
        return reply(&mut tcp, 502, "the network broker closed the connection");
    }
    let mut a = [0u8; 1];
    let ans = match pipe.read(&mut a, Some(ANSWER_WAIT)) {
        ReadRes::Data(_) => a[0],
        ReadRes::Timeout => return reply(&mut tcp, 504, "the network broker did not answer in time"),
        ReadRes::Eof => return reply(&mut tcp, 502, "the network broker closed the connection"),
    };
    match ans {
        proto::ANS_OK => {}
        proto::ANS_REFUSED => return reply(&mut tcp, 403, "destination refused (private, local or special address, or not allowed)"),
        _ => return reply(&mut tcp, 502, "the network broker could not connect to the destination"),
    }
    let sent = match upstream_head {
        Some(h) => pipe.write_all(h),
        None => tcp.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n"),
    };
    if sent.is_err() || (!extra.is_empty() && pipe.write_all(&extra).is_err()) {
        return;
    }
    let _ = pump_tcp_pipe(&tcp, &pipe, None);
}

/// Whether the broker pipe still exists (an unreadable answer counts as "there").
fn pipe_gone(path: &[u16]) -> bool {
    // SAFETY: `path` is NUL-terminated; a 1 ms wait only asks whether the pipe exists
    let ok = unsafe { WaitNamedPipeW(path.as_ptr(), 1) };
    ok == 0 && unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_FILE_NOT_FOUND
}

/// The `__netproxy` entry point: serves until the broker pipe is gone (exit 0) or the job ends it.
pub fn run(args: &[String]) -> i32 {
    let (Some(pipe_path), Some(port)) = (args.first(), args.get(1).and_then(|p| p.parse::<u16>().ok())) else {
        eprintln!("usage: code-sbx {NETPROXY_ARG} <pipe path> <port>");
        return 2;
    };
    if !pipe_path.starts_with(PIPE_PREFIX) || pipe_path.len() > 120 {
        eprintln!("netproxy: refusing a pipe path outside {PIPE_PREFIX}*");
        return 2;
    }
    let listener = match bind_exclusive_loopback(port) {
        Ok(l) => l,
        Err(e) => {
            println!("netproxy: BIND FAILED 127.0.0.1:{port}: {e} (os error {:?})", e.raw_os_error());
            return 3;
        }
    };
    let bound = listener.local_addr().map_or(port, |a| a.port());
    let path: &'static str = Box::leak(pipe_path.clone().into_boxed_str());
    let _acceptor = Acceptor::spawn(listener, "proxy", move |tcp, _| handle(tcp, path));
    println!("netproxy {} {READY_MARK}{bound}", std::process::id());
    let wide = to_wide(path);
    let mut gone = 0;
    loop {
        std::thread::sleep(Duration::from_secs(2));
        gone = if pipe_gone(&wide) { gone + 1 } else { 0 };
        if gone >= GONE_CHECKS {
            println!("netproxy: the broker pipe is gone, exiting");
            return 0;
        }
    }
}

/// The port from the proxy's start-up output.
pub fn parse_ready(output: &str) -> Option<u16> {
    let i = output.find(READY_MARK)? + READY_MARK.len();
    let digits: String = output[i..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u16>().ok().filter(|p| *p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(s: &str) -> Head {
        parse_head(format!("{s}\r\n\r\n").as_bytes()).expect("head")
    }

    fn http(s: &str) -> (String, String) {
        match classify(&head(s)).expect("request") {
            Request::Http { authority, head } => (authority, String::from_utf8(head).unwrap()),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn connect_needs_a_host_and_a_port() {
        assert_eq!(classify(&head("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443")), Ok(Request::Connect { authority: "example.com:443".into() }));
        assert_eq!(classify(&head("connect [2606:4700::1111]:443 HTTP/1.1")), Ok(Request::Connect { authority: "[2606:4700::1111]:443".into() }));
        assert_eq!(classify(&head("CONNECT 10.0.0.1:443 HTTP/1.1")), Ok(Request::Connect { authority: "10.0.0.1:443".into() }));
        for bad in ["CONNECT example.com HTTP/1.1", "CONNECT example.com:0 HTTP/1.1", "CONNECT user@example.com:443 HTTP/1.1", "CONNECT example.com:443/x HTTP/1.1", "CONNECT :443 HTTP/1.1", "CONNECT http://example.com:443 HTTP/1.1"] {
            assert_eq!(classify(&head(bad)).unwrap_err().0, 400, "{bad}");
        }
    }

    #[test]
    fn absolute_form_http_becomes_origin_form_with_connection_close() {
        let (a, h) = http("GET http://example.com/a/b?x=1 HTTP/1.1\r\nHost: other\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic eA==\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nAccept: */*\r\nX-Keep: yes");
        assert_eq!(a, "example.com:80");
        assert_eq!(h, "GET /a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nX-Keep: yes\r\nConnection: close\r\n\r\n");
        let (a, h) = http("POST http://example.com:8080 HTTP/1.0\r\nContent-Length: 3");
        assert_eq!(a, "example.com:8080");
        assert!(h.starts_with("POST / HTTP/1.1\r\nHost: example.com:8080\r\nContent-Length: 3\r\n"), "{h}");
        let (a, h) = http("GET http://example.com?q=2 HTTP/1.1");
        assert_eq!(a, "example.com:80");
        assert!(h.starts_with("GET /?q=2 HTTP/1.1\r\n"), "{h}");
        let (a, _) = http("GET HTTP://[2606:4700::1111]:81/x HTTP/1.1");
        assert_eq!(a, "[2606:4700::1111]:81");
        // a private literal is parsed like any other: the broker refuses it, not the proxy
        assert_eq!(http("GET http://10.0.0.1/ HTTP/1.1").0, "10.0.0.1:80");
    }

    #[test]
    fn requests_the_proxy_does_not_serve_are_answered_400() {
        for bad in [
            "GET / HTTP/1.1\r\nHost: example.com",
            "GET https://example.com/ HTTP/1.1",
            "GET ftp://example.com/ HTTP/1.1",
            "GET http://user:pw@example.com/ HTTP/1.1",
            "GET http://example.com:99999/ HTTP/1.1",
            "GET http:///path HTTP/1.1",
            "GET http://exa mple.com/ HTTP/1.1",
            "POST http://example.com/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
        ] {
            let r = parse_head(format!("{bad}\r\n\r\n").as_bytes()).map_err(|_| (400, "malformed")).and_then(|h| classify(&h));
            assert_eq!(r.unwrap_err().0, 400, "{bad}");
        }
        // heads the strict parser itself refuses
        for bad in ["GET http://example.com/ HTTP/2", "GET http://example.com/", "G ET http://example.com/ HTTP/1.1", "GET http://example.com/ HTTP/1.1\r\n folded: x"] {
            assert!(parse_head(format!("{bad}\r\n\r\n").as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_ready_line_is_parsed() {
        assert_eq!(parse_ready("netproxy 123 listening 127.0.0.1:49152\n"), Some(49152));
        assert_eq!(parse_ready("netproxy: BIND FAILED"), None);
        assert_eq!(parse_ready("listening 127.0.0.1:0"), None);
        assert_eq!(parse_ready("listening 127.0.0.1:99999"), None);
    }

    #[test]
    fn the_proxy_refuses_a_pipe_outside_its_namespace() {
        assert_eq!(run(&[r"\\.\pipe\something-else".into(), "0".into()]), 2);
        assert_eq!(run(&[r"\\.\pipe\codesbx-net-x".into()]), 2);
        assert_eq!(run(&[]), 2);
    }
}
