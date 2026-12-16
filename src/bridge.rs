//! Host bridge (M009 Step 3): a loopback listener on the IDE port that forwards HTTP and WebSocket
//! traffic to the IDE server's host pipe path and enforces the connection token on EVERY request,
//! including WebSocket upgrades (the server itself checks it only on the first protocol message).
//!
//! Token: `?tkn=` (exactly one value; when present it must be right) or the server's own
//! `vscode-tkn` cookie. Anything else gets 403 and nothing is forwarded (the pipe is not even opened).
//! One HTTP request per TCP connection (`Connection: close` is forced on non-upgrade requests);
//! after an accepted upgrade the connection is relayed byte for byte. The token is never logged.
//! Protocol-level (post-handshake) WebSocket messages are not inspected (open todo, see status).

use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::job::SandboxJob;
use crate::netutil::{
    Acceptor, Head, NetLog, Pipe, bind_exclusive_loopback, ct_eq, deny, log_path, parse_head, pct_decode, pump_tcp_pipe,
    read_head,
};

pub const IDE_PORT_FIRST: u16 = 47613;
pub const IDE_PORT_LAST: u16 = 47699;
pub const LAST_PORT_FILE: &str = "last-ide-port.txt";
const COOKIE_NAME: &str = "vscode-tkn";
const UPGRADE_IDLE: Duration = Duration::from_secs(3600);

/// Order in which the IDE port is tried: the last-used port (when inside the range), then 47613,
/// then the rest of 47613..=47699. No duplicates.
pub fn port_candidates(last: Option<u16>) -> Vec<u16> {
    let mut v = Vec::new();
    if let Some(p) = last.filter(|p| (IDE_PORT_FIRST..=IDE_PORT_LAST).contains(p)) {
        v.push(p);
    }
    for p in IDE_PORT_FIRST..=IDE_PORT_LAST {
        if !v.contains(&p) {
            v.push(p);
        }
    }
    v
}

pub fn read_last_port(data_dir: &Path) -> Option<u16> {
    std::fs::read_to_string(data_dir.join(LAST_PORT_FILE)).ok()?.trim().parse().ok()
}

fn write_last_port(data_dir: &Path, port: u16) {
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(data_dir.join(LAST_PORT_FILE), port.to_string());
}

/// First candidate for which `bind` succeeds (a busy port or a Windows excluded range just fails).
pub fn bind_first<T>(
    candidates: &[u16],
    mut bind: impl FnMut(u16) -> std::io::Result<T>,
) -> Result<(u16, T), String> {
    for &p in candidates {
        if let Ok(v) = bind(p) {
            return Ok((p, v));
        }
    }
    Err(format!("no free IDE port in {IDE_PORT_FIRST}-{IDE_PORT_LAST}"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow { upgrade: bool },
    Deny(&'static str),
}

/// The token rule for one request head, after the Host and (upgrade only) Origin rules: only this
/// port on loopback names (DNS-rebinding and cross-site WebSocket defence in depth).
pub fn check_request(h: &Head, token: &str, port: u16) -> Verdict {
    if token.is_empty() {
        return Verdict::Deny("no token configured");
    }
    let mut hosts = h.headers.iter().filter(|x| x.name == "host").peekable();
    let host_ok = hosts.peek().is_some()
        && hosts.all(|x| {
            let v = x.value.trim();
            v.eq_ignore_ascii_case(&format!("127.0.0.1:{port}")) || v.eq_ignore_ascii_case(&format!("localhost:{port}"))
        });
    if !host_ok {
        return Verdict::Deny("bad host");
    }
    if h.is_websocket_upgrade()
        && h.headers.iter().filter(|x| x.name == "origin").any(|x| {
            let v = x.value.trim();
            v != format!("http://127.0.0.1:{port}") && v != format!("http://localhost:{port}")
        })
    {
        return Verdict::Deny("bad origin");
    }
    let tb = token.as_bytes();
    let query = h.target.split_once('?').map_or("", |x| x.1);
    let query = query.split('#').next().unwrap_or("");
    let tkns: Vec<String> = query
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct_decode(k) == "tkn").then(|| pct_decode(v))
        })
        .collect();
    let ok = if !tkns.is_empty() {
        tkns.len() == 1 && ct_eq(tkns[0].as_bytes(), tb)
    } else {
        h.headers.iter().filter(|x| x.name == "cookie").any(|x| {
            x.value.split(';').any(|c| match c.trim().split_once('=') {
                Some((k, v)) => k == COOKIE_NAME && ct_eq(pct_decode(v).as_bytes(), tb),
                None => false,
            })
        })
    };
    if ok { Verdict::Allow { upgrade: h.is_websocket_upgrade() } } else { Verdict::Deny("no valid token") }
}

/// Head to forward: the client's own lines; `Connection` forced to close unless it is an upgrade.
fn forward_head(h: &Head, upgrade: bool) -> Vec<u8> {
    let mut out = format!("{}\r\n", h.first_line).into_bytes();
    for x in &h.headers {
        if !upgrade && x.name == "connection" {
            continue;
        }
        out.extend_from_slice(x.raw.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !upgrade {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct Ctx {
    pipe_path: String,
    token: String,
    port: u16,
    log: Arc<NetLog>,
    /// the session job: the pipe server must be one of its processes (L9). `None` only in tests
    /// against a host test server.
    job: Option<Arc<SandboxJob>>,
}

/// L9: the process serving `pipe` must be a live process of the sandbox job (like the tunnel's
/// relay check), so a process that squats the pipe name outside our job never gets IDE traffic.
pub(crate) fn server_in_job(pipe: &Pipe, job: &SandboxJob) -> Result<(), String> {
    let pid = pipe.server_pid().ok_or("pipe server unknown")?;
    if job.live_pids()?.contains(&pid) {
        Ok(())
    } else {
        Err(format!("pipe server pid {pid} is not a sandbox job process"))
    }
}

fn handle(mut tcp: TcpStream, ctx: &Ctx, id: usize) {
    let (head, extra) = match read_head(&mut tcp) {
        Ok(x) => x,
        Err(code) => {
            ctx.log.log(&format!("bridge {id}: {code} while reading the request head"));
            return deny(&mut tcp, code, "bridge");
        }
    };
    let h = match parse_head(&head) {
        Ok(h) => h,
        Err(why) => {
            ctx.log.log(&format!("bridge {id}: deny 400 ({why})"));
            return deny(&mut tcp, 400, "bridge");
        }
    };
    let what = format!("{} http://127.0.0.1:{}{}", h.method, ctx.port, log_path(&h.target));
    let upgrade = match check_request(&h, &ctx.token, ctx.port) {
        Verdict::Allow { upgrade } => upgrade,
        Verdict::Deny(why) => {
            ctx.log.log(&format!("bridge {id}: deny {what} ({why})"));
            return deny(&mut tcp, 403, "bridge");
        }
    };
    ctx.log.log(&format!("bridge {id}: allow {what} upgrade={upgrade}"));
    let pipe = match Pipe::open(&ctx.pipe_path) {
        Ok(p) => p,
        Err(e) => {
            ctx.log.log(&format!("bridge {id}: 502 {e}"));
            return deny(&mut tcp, 502, "bridge");
        }
    };
    if let Some(job) = &ctx.job {
        if let Err(e) = server_in_job(&pipe, job) {
            ctx.log.log(&format!("bridge {id}: 502 {e}"));
            return deny(&mut tcp, 502, "bridge");
        }
    }
    if pipe.write_all(&forward_head(&h, upgrade)).is_err() || (!extra.is_empty() && pipe.write_all(&extra).is_err()) {
        ctx.log.log(&format!("bridge {id}: pipe write failed"));
        return;
    }
    let (why, up, down) = pump_tcp_pipe(&tcp, &pipe, Some(UPGRADE_IDLE));
    ctx.log.log(&format!("bridge {id}: closed ({why}) up={up}B down={down}B"));
}

/// The running bridge. Dropping it stops accepting and closes the port.
pub struct Bridge {
    acceptor: Acceptor,
}

impl Bridge {
    /// Choose the IDE port (last-used from `data_dir`, 47613, then the first free one up to 47699),
    /// remember it, and serve until dropped. `job`: the pipe server must be a process of it (L9).
    pub fn start(
        data_dir: &Path,
        pipe_path: String,
        token: String,
        log: Arc<NetLog>,
        job: Option<Arc<SandboxJob>>,
    ) -> Result<Self, String> {
        let cands = port_candidates(read_last_port(data_dir));
        let (port, listener) = bind_first(&cands, bind_exclusive_loopback)?;
        write_last_port(data_dir, port);
        log.log(&format!("bridge listening 127.0.0.1:{port} (token enforced on every request)"));
        let ctx = Ctx { pipe_path, token, port, log, job };
        Ok(Self { acceptor: Acceptor::spawn(listener, "bridge", move |tcp, id| handle(tcp, &ctx, id)) })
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

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    fn verdict(req: &str) -> Verdict {
        check_request(&parse_head(req.as_bytes()).unwrap(), TOKEN, 47613)
    }

    #[test]
    fn host_and_origin_must_name_this_loopback_port() {
        let ok = Verdict::Allow { upgrade: false };
        let get = |host: &str| verdict(&format!("GET /?tkn={TOKEN} HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(get("Host: 127.0.0.1:47613\r\n"), ok);
        assert_eq!(get("Host: LocalHost:47613\r\n"), ok);
        for bad in [
            "Host: evil.example:47613\r\n",
            "",
            "Host: 127.0.0.1:47613.evil.com\r\n",
            "Host: 127.0.0.1:47614\r\n",
            "Host: 127.0.0.1\r\n",
            "Host: 127.0.0.1:47613\r\nHost: evil.example\r\n",
        ] {
            assert_eq!(get(bad), Verdict::Deny("bad host"), "{bad:?}");
        }
        let ws = |origin: &str| {
            verdict(&format!(
                "GET /?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n{origin}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            ))
        };
        let up = Verdict::Allow { upgrade: true };
        assert_eq!(ws(""), up);
        assert_eq!(ws("Origin: http://127.0.0.1:47613\r\n"), up);
        assert_eq!(ws("Origin: http://localhost:47613\r\n"), up);
        for bad in ["Origin: http://evil.com\r\n", "Origin: null\r\n", "Origin: http://127.0.0.1:1\r\n", "Origin: https://127.0.0.1:47613\r\n"] {
            assert_eq!(ws(bad), Verdict::Deny("bad origin"), "{bad:?}");
        }
    }

    #[test]
    fn port_order_is_last_used_then_47613_then_the_rest() {
        let c = port_candidates(Some(47650));
        assert_eq!(c[0], 47650);
        assert_eq!(c[1], 47613);
        assert_eq!(c[2], 47614);
        assert_eq!(c.len(), 87);
        assert_eq!(*c.last().unwrap(), 47699);
        let c = port_candidates(None);
        assert_eq!((c[0], c[1], c.len()), (47613, 47614, 87));
        // last-used outside the range or equal to 47613 never duplicates or escapes the range
        assert_eq!(port_candidates(Some(80)), port_candidates(None));
        assert_eq!(port_candidates(Some(47613)), port_candidates(None));
    }

    #[test]
    fn bind_first_skips_ports_that_fail() {
        let c = port_candidates(Some(47620));
        let (p, _) = bind_first(&c, |p| {
            if p == 47620 || p == 47613 || p == 47614 {
                Err(std::io::Error::from_raw_os_error(10013))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(p, 47615);
        assert!(bind_first(&c, |_| Err::<(), _>(std::io::Error::from_raw_os_error(10048))).is_err());
    }

    #[test]
    fn last_port_roundtrips_through_the_data_dir() {
        let d = crate::env_host_tests::project_tmp("m009-lastport");
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(read_last_port(&d), None);
        write_last_port(&d, 47633);
        assert_eq!(read_last_port(&d), Some(47633));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn token_in_query_is_accepted_and_wrong_or_missing_is_refused() {
        assert_eq!(verdict(&format!("GET /?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n\r\n")), Verdict::Allow { upgrade: false });
        assert!(matches!(verdict("GET /?tkn=nope HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n\r\n"), Verdict::Deny(_)));
        assert!(matches!(verdict("GET / HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n\r\n"), Verdict::Deny(_)));
        // two tkn values, even when one is right
        assert!(matches!(
            verdict(&format!("GET /?tkn={TOKEN}&tkn=x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n\r\n")),
            Verdict::Deny(_)
        ));
        // a wrong tkn is not rescued by a right cookie
        assert!(matches!(
            verdict(&format!("GET /?tkn=bad HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: vscode-tkn={TOKEN}\r\n\r\n")),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn cookie_is_accepted_only_with_the_right_value() {
        assert_eq!(
            verdict(&format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: a=b; vscode-tkn={TOKEN}\r\n\r\n")),
            Verdict::Allow { upgrade: false }
        );
        assert!(matches!(verdict("GET /x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: vscode-tkn=wrong\r\n\r\n"), Verdict::Deny(_)));
        assert!(matches!(verdict("GET /x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: other=1\r\n\r\n"), Verdict::Deny(_)));
        assert!(matches!(
            verdict(&format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: x-vscode-tkn={TOKEN}\r\n\r\n")),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn websocket_upgrades_need_the_token_too() {
        let ws = "Upgrade: websocket\r\nConnection: Upgrade\r\n";
        assert!(matches!(verdict(&format!("GET /?reconnectionToken=a HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n{ws}\r\n")), Verdict::Deny(_)));
        assert_eq!(
            verdict(&format!("GET /?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n{ws}\r\n")),
            Verdict::Allow { upgrade: true }
        );
        assert_eq!(
            verdict(&format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:47613\r\nCookie: vscode-tkn={TOKEN}\r\n{ws}\r\n")),
            Verdict::Allow { upgrade: true }
        );
    }

    #[test]
    fn empty_configured_token_refuses_everything() {
        let h = parse_head(b"GET /?tkn= HTTP/1.1\r\nHost: 127.0.0.1:47613\r\n\r\n").unwrap();
        assert!(matches!(check_request(&h, "", 47613), Verdict::Deny(_)));
    }

    /// L9: a pipe server that is not a process of the session job (here: this test process) gets
    /// nothing; the client gets 502.
    #[test]
    fn a_pipe_server_outside_the_job_gets_no_traffic() {
        use crate::netutil::ReadRes;
        use std::io::{Read, Write};
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT};

        let path = format!(r"\\.\pipe\code-sbx-test-l9-{}", std::process::id());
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
        let server = unsafe { Pipe::from_raw(h) }.unwrap();
        let got = std::thread::spawn(move || {
            if !server.connect() {
                return 0;
            }
            let mut buf = [0u8; 4096];
            let mut n = 0;
            loop {
                match server.read(&mut buf, Some(Duration::from_secs(10))) {
                    ReadRes::Data(k) => n += k,
                    ReadRes::Timeout | ReadRes::Eof => return n,
                }
            }
        });
        let d = crate::env_host_tests::project_tmp(&format!("m011-l9-{}", std::process::id()));
        let _g = crate::env_host_tests::TmpGuard(d.clone());
        let job = Arc::new(SandboxJob::create().unwrap());
        let log = NetLog::new(None);
        let b = Bridge::start(&d, path, TOKEN.into(), log.clone(), Some(job)).unwrap();
        let mut s = TcpStream::connect(("127.0.0.1", b.port())).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(format!("GET /?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", b.port()).as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
        assert_eq!(got.join().unwrap(), 0, "nothing reached the pipe server");
        assert!(log.recent().iter().any(|l| l.contains("not a sandbox job process")), "{:?}", log.recent());
    }

    #[test]
    fn forward_head_forces_close_except_for_upgrades() {
        let h = parse_head(b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nX: 1\r\n\r\n").unwrap();
        let s = String::from_utf8(forward_head(&h, false)).unwrap();
        assert_eq!(s, "GET /a HTTP/1.1\r\nHost: h\r\nX: 1\r\nConnection: close\r\n\r\n");
        let h = parse_head(b"GET /a HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
        let s = String::from_utf8(forward_head(&h, true)).unwrap();
        assert!(s.contains("Connection: Upgrade") && !s.contains("close"));
    }
}
