//! The in-sandbox relay (M009 Step 3): the hidden `code-sbx __relay <pipe name>` subcommand, started
//! as a Session background process from the staged `tools\code-sbx-probe.exe` copy.
//!
//! It serves a named pipe in the container namespace (`\\.\pipe\LOCAL\<name>`). For each connection
//! the host sends one line, `CONNECT 127.0.0.1:<port>` or `CONNECT [::1]:<port>`; the relay connects to
//! that port on loopback INSIDE the sandbox (same-sandbox loopback works, S26a) and pumps bytes both
//! ways. The address is one of two constants, only the port comes from the line. Only the host side
//! (the tunnel) is meant to talk to it, and the tunnel verifies that the pipe server is a job process.

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::ptr::null;
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::ide_server::{container_pipe_path, host_pipe_path, random_hex};
use crate::netutil::{Pipe, ReadRes, pump_tcp_pipe};
use crate::session::{BackgroundProcess, PROBE_EXE_NAME, Session};
use crate::{join_win32_args, to_wide};

pub const RELAY_ARG: &str = "__relay";
const READY_MARK: &str = "listening";
const READY_TIMEOUT: Duration = Duration::from_secs(20);

/// `CONNECT 127.0.0.1:<port>` or `CONNECT [::1]:<port>` (no newline); anything else is refused.
pub fn parse_line(line: &[u8]) -> Option<(bool, u16)> {
    let (ipv6, rest) = if let Some(r) = line.strip_prefix(b"CONNECT 127.0.0.1:") {
        (false, r)
    } else {
        (true, line.strip_prefix(b"CONNECT [::1]:")?)
    };
    if rest.is_empty() || rest.len() > 5 || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let port = std::str::from_utf8(rest).ok()?.parse::<u16>().ok().filter(|p| *p != 0)?;
    Some((ipv6, port))
}

pub fn connect_line(ipv6: bool, port: u16) -> String {
    if ipv6 { format!("CONNECT [::1]:{port}\n") } else { format!("CONNECT 127.0.0.1:{port}\n") }
}

fn new_instance(path: &[u16], first: bool) -> Option<Pipe> {
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            1 << 20,
            1 << 20,
            0,
            null(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: a valid overlapped pipe instance just created here, owned by nobody else
    unsafe { Pipe::from_raw(h) }.ok()
}

fn serve(pipe: Pipe) {
    // the request line must arrive quickly
    let end = Instant::now() + Duration::from_secs(10);
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 256];
    let nl = loop {
        if let Some(i) = buf.iter().position(|c| *c == b'\n') {
            break i;
        }
        if buf.len() > 64 {
            return;
        }
        let Some(left) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else { return };
        match pipe.read(&mut tmp, Some(left)) {
            ReadRes::Data(n) => buf.extend_from_slice(&tmp[..n]),
            ReadRes::Timeout | ReadRes::Eof => return,
        }
    };
    let rest = buf.split_off(nl + 1);
    let Some((ipv6, port)) = parse_line(&buf[..nl]) else {
        println!("refused: bad request line ({} bytes)", nl);
        return;
    };
    let addr = if ipv6 {
        SocketAddr::from((Ipv6Addr::LOCALHOST, port))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    };
    let tcp = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(t) => t,
        Err(e) => {
            println!("connect {addr} failed: os_error={:?}", e.raw_os_error());
            return;
        }
    };
    if !rest.is_empty() && (&tcp).write_all(&rest).is_err() {
        return;
    }
    let (why, up, down) = pump_tcp_pipe(&tcp, &pipe, None);
    // let the host read everything that is still in the pipe before the instance is closed
    pipe.flush();
    println!("port {port}: closed ({why}) tcp->pipe={up}B pipe->tcp={down}B");
}
/// The `__relay` entry point: never returns while the pipe can be served.
pub fn run(args: &[String]) -> i32 {
    let Some(name) = args.first().filter(|n| {
        (1..=64).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }) else {
        eprintln!("usage: code-sbx __relay <pipe name>");
        return 2;
    };
    let path = to_wide(&container_pipe_path(name));
    let Some(mut cur) = new_instance(&path, true) else {
        eprintln!("relay: cannot create the pipe (error {})", unsafe { GetLastError() });
        return 1;
    };
    println!("relay {} listening", std::process::id());
    loop {
        let connected = cur.connect();
        let next = loop {
            if let Some(n) = new_instance(&path, false) {
                break n;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let done = std::mem::replace(&mut cur, next);
        if connected {
            std::thread::spawn(move || serve(done));
        } else {
            drop(done);
        }
    }
}

/// Host side: the running relay process and the host-visible path of its pipe.
pub struct Relay {
    proc: Option<Arc<BackgroundProcess>>,
    host_pipe: String,
}

impl Relay {
    /// Start `tools\code-sbx-probe.exe __relay <name>` inside `session` and wait until it listens.
    pub fn start(session: &Session, dist_root: &Path) -> Result<Self, String> {
        let exe = dist_root.join("tools").join(PROBE_EXE_NAME);
        if !exe.is_file() {
            return Err(format!("{} is missing (the session stages it)", exe.display()));
        }
        let name = format!("codesbx-relay-{}", random_hex(8)?);
        let session_id = crate::isolation::session_kind()
            .1
            .ok_or_else(|| "session id of this process is unknown".to_string())?;
        let host_pipe = host_pipe_path(session_id, &session.ac_sid_string()?, &name);
        let cmdline = join_win32_args(&[&exe.to_string_lossy(), RELAY_ARG, &name]);
        let proc = session.spawn_background(&exe, &cmdline, Path::new(&session.drive_root), &[])?;
        let me = Self { proc: Some(Arc::new(proc)), host_pipe };
        let until = Instant::now() + READY_TIMEOUT;
        loop {
            let p = me.proc.as_ref().ok_or("relay not started")?;
            if p.output_text().contains(READY_MARK) {
                return Ok(me);
            }
            if let Some(code) = p.exit_code() {
                return Err(format!("relay exited with {code}: {}", p.output_text().trim()));
            }
            if Instant::now() >= until {
                return Err(format!("relay did not listen within {READY_TIMEOUT:?}"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn host_pipe_path(&self) -> &str {
        &self.host_pipe
    }

    pub fn pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.pid)
    }

    /// Shared handle of the relay process, for the watchdog (the process itself still ends only through
    /// `stop` or the job).
    pub fn process_handle(&self) -> Option<Arc<BackgroundProcess>> {
        self.proc.clone()
    }

    /// End exactly the relay process (by handle). Idempotent.
    pub fn stop(&mut self) -> Result<String, String> {
        let Some(p) = self.proc.take() else {
            return Ok("relay already stopped".into());
        };
        p.terminate_and_wait(5)?;
        Ok(format!("relay (pid {}) stopped", p.pid))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Err(e) = self.stop() {
            eprintln!("code-sbx: relay stop problem: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_line_is_exactly_connect_loopback_port() {
        assert_eq!(parse_line(b"CONNECT 127.0.0.1:8080"), Some((false, 8080)));
        assert_eq!(parse_line(b"CONNECT [::1]:65535"), Some((true, 65535)));
        for bad in [
            &b"CONNECT 127.0.0.1:0"[..],
            b"CONNECT 127.0.0.1:65536",
            b"CONNECT 127.0.0.1:",
            b"CONNECT 127.0.0.2:80",
            b"CONNECT localhost:80",
            b"CONNECT 10.0.0.1:80",
            b"CONNECT [::2]:80",
            b"GET / HTTP/1.1",
            b"CONNECT 127.0.0.1:80 ",
            b"CONNECT 127.0.0.1:+80",
        ] {
            assert_eq!(parse_line(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn connect_line_matches_the_parser() {
        for (v6, p) in [(false, 1u16), (true, 9999)] {
            let l = connect_line(v6, p);
            assert_eq!(parse_line(l.trim_end().as_bytes()), Some((v6, p)));
        }
    }
}
