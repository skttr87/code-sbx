//! The network layer of a session (M012 Step 1A): the host broker, the in-sandbox proxy process and the watchdog
//! that restarts the proxy. The session starts one [`NetGuard`] per launch (Proxy and Product mode alike), adds
//! [`NetHandle::env_vars`] to the session environment, runs the launch self-check (`netcheck.rs`) and stops the
//! guard at teardown.
//!
//! The proxy is a Session background process of the staged exe (`code-sbx-probe.exe __netproxy <pipe> <port>`).
//! The first start lets the OS pick the port (printed by the proxy); a restart reuses the same port because the
//! running processes carry it in their environment. If the proxy dies the watchdog starts a new one, nothing
//! else: a direct connection is never offered as a fallback (the token cannot change mid-session, and in Proxy
//! mode there is no other way out anyway). Restarts back off 250 ms doubling to 5 s and reset only after 30 s
//! of uptime. The proxy is spawned with a process/thread descriptor without an AppContainer ACE (see
//! `appcontainer::shield_spawns_from_sandbox`), so sandbox processes cannot terminate it and bind its port.
//!
//! Nothing here writes a log or a file; the broker's decisions reach only the optional observer (step 1B).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::job::SandboxJob;
use crate::netbroker::{Broker, BrokerParams, Observer, Resolver, Stats};
use crate::netcheck::{proxy_env, proxy_url};
use crate::netmode::NetMode;
use crate::netproxy::{NETPROXY_ARG, parse_ready};
use crate::session::BackgroundProcess;
use crate::tunnel::LocalAddrs;
use crate::{ide_server, join_win32_args};

/// Starts the proxy process: `(exe, command line)`.
pub type Spawner = Arc<dyn Fn(&Path, &str) -> Result<BackgroundProcess, String> + Send + Sync>;

const READY_WAIT: Duration = Duration::from_secs(20);
const WATCH_TICK: Duration = Duration::from_millis(250);
const BACKOFF_BASE: Duration = Duration::from_millis(250);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// A proxy that stayed up this long resets the restart backoff.
const STABLE_UP: Duration = Duration::from_secs(30);

pub struct NetStart {
    pub mode: NetMode,
    pub reason: String,
    pub job: Arc<SandboxJob>,
    pub ac_sid: String,
    pub user_sid: String,
    pub proxy_exe: PathBuf,
    pub spawn: Spawner,
    pub observer: Option<Observer>,
    /// tests only: the broker's name resolution and local address list
    pub resolver: Option<Resolver>,
    pub local: Option<LocalAddrs>,
}

struct Shared {
    mode: NetMode,
    reason: String,
    pipe_path: String,
    proxy_exe: PathBuf,
    spawn: Spawner,
    port: AtomicU16,
    proxy: Mutex<Option<Arc<BackgroundProcess>>>,
    restarts: AtomicU32,
    stop: AtomicBool,
    stats: Arc<Stats>,
}

/// A cheap handle on a running guard (the session keeps one for the caller and for tests).
#[derive(Clone)]
pub struct NetHandle(Arc<Shared>);

impl NetHandle {
    pub fn mode(&self) -> NetMode {
        self.0.mode
    }

    /// Why this mode was chosen (one line, for the security log).
    pub fn reason(&self) -> &str {
        &self.0.reason
    }

    /// The proxy's loopback port (fixed for the whole session).
    pub fn port(&self) -> u16 {
        self.0.port.load(Ordering::SeqCst)
    }

    /// Process id of the running proxy, `None` while it is being restarted.
    pub fn proxy_pid(&self) -> Option<u32> {
        let g = self.0.proxy.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().filter(|p| p.exit_code().is_none()).map(|p| p.pid)
    }

    /// How many times the watchdog started a new proxy.
    pub fn restarts(&self) -> u32 {
        self.0.restarts.load(Ordering::SeqCst)
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.0.stats.clone()
    }

    pub fn pipe_path(&self) -> &str {
        &self.0.pipe_path
    }

    /// The variables every sandbox process of the session gets, in both modes.
    pub fn env_vars(&self) -> Vec<(&'static str, String)> {
        proxy_env(&proxy_url(self.port()))
    }

    /// Host tests: end exactly the running proxy (the watchdog must bring it back).
    #[cfg(test)]
    pub(crate) fn kill_proxy_for_tests(&self) -> Option<u32> {
        let p = self.0.proxy.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
        p.terminate_and_wait(5).ok()?;
        Some(p.pid)
    }
}

pub struct NetGuard {
    handle: NetHandle,
    broker: Broker,
    watchdog: Option<JoinHandle<()>>,
}

fn start_proxy(sh: &Shared, port: u16) -> Result<Arc<BackgroundProcess>, String> {
    let cmd = join_win32_args(&[&sh.proxy_exe.to_string_lossy(), NETPROXY_ARG, &sh.pipe_path, &port.to_string()]);
    let p = Arc::new((sh.spawn)(&sh.proxy_exe, &cmd)?);
    let until = Instant::now() + READY_WAIT;
    loop {
        if let Some(bound) = parse_ready(&p.output_text()) {
            if port != 0 && bound != port {
                let _ = p.terminate_and_wait(5);
                return Err(format!("the proxy bound port {bound}, expected {port}"));
            }
            sh.port.store(bound, Ordering::SeqCst);
            return Ok(p);
        }
        if let Some(code) = p.exit_code() {
            return Err(format!("the proxy exited with {code}: {}", p.output_text().trim()));
        }
        if Instant::now() >= until {
            let _ = p.terminate_and_wait(5);
            return Err(format!("the proxy did not listen within {READY_WAIT:?}: {}", p.output_text().trim()));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn watch(sh: &Shared) {
    // `delay` = the wait before the next restart. It doubles with every death or failed start (250 ms .. 5 s) and
    // goes back to the base only after a proxy stayed up for STABLE_UP, so a process that keeps killing the proxy
    // gets at most one respawn per BACKOFF_MAX. Never a direct fallback, never give up.
    let mut delay = BACKOFF_BASE;
    let mut up_since = Instant::now();
    let mut waiting = false; // a death was seen and `next_try` is set
    let mut next_try = Instant::now();
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(WATCH_TICK);
        let dead = {
            let g = sh.proxy.lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().is_none_or(|p| p.exit_code().is_some())
        };
        if !dead {
            if up_since.elapsed() >= STABLE_UP {
                delay = BACKOFF_BASE;
            }
            continue;
        }
        if sh.stop.load(Ordering::SeqCst) {
            break;
        }
        if !waiting {
            waiting = true;
            next_try = Instant::now() + delay;
            delay = (delay * 2).min(BACKOFF_MAX);
        }
        if Instant::now() < next_try {
            continue;
        }
        match start_proxy(sh, sh.port.load(Ordering::SeqCst)) {
            Ok(p) => {
                sh.restarts.fetch_add(1, Ordering::SeqCst);
                if sh.stop.load(Ordering::SeqCst) {
                    let _ = p.terminate_and_wait(5);
                    break;
                }
                *sh.proxy.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                waiting = false;
                up_since = Instant::now();
            }
            Err(_) => {
                // the old proxy's port may still be held for a moment; wait longer each time
                next_try = Instant::now() + delay;
                delay = (delay * 2).min(BACKOFF_MAX);
            }
        }
    }
}

/// Host tests: make the next `NetGuard::start` fail as if the broker could not start.
#[cfg(test)]
static FAIL_START_FOR_TESTS: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn fail_start_for_tests(on: bool) {
    FAIL_START_FOR_TESTS.store(on, Ordering::SeqCst);
}

impl NetGuard {
    pub fn start(s: NetStart) -> Result<NetGuard, String> {
        #[cfg(test)]
        if FAIL_START_FOR_TESTS.load(Ordering::SeqCst) {
            return Err("network broker could not start: injected by a host test".to_string());
        }
        let pipe_name = format!("codesbx-net-{}", ide_server::random_hex(8)?);
        let job = s.job.clone();
        let broker = Broker::start(BrokerParams {
            pipe_name,
            ac_sid: s.ac_sid,
            user_sid: s.user_sid,
            pid_ok: Box::new(move |pid| job.live_pids().is_ok_and(|v| v.contains(&pid))),
            resolver: s.resolver,
            local: s.local,
            observer: s.observer,
        })
        .map_err(|e| format!("network broker could not start: {e}"))?;
        let shared = Arc::new(Shared {
            mode: s.mode,
            reason: s.reason,
            pipe_path: broker.pipe_path.clone(),
            proxy_exe: s.proxy_exe,
            spawn: s.spawn,
            port: AtomicU16::new(0),
            proxy: Mutex::new(None),
            restarts: AtomicU32::new(0),
            stop: AtomicBool::new(false),
            stats: broker.stats(),
        });
        // `broker` stops itself when dropped, so an early error below leaves nothing behind
        let first = start_proxy(&shared, 0).map_err(|e| format!("network proxy could not start: {e}"))?;
        *shared.proxy.lock().unwrap_or_else(|e| e.into_inner()) = Some(first);
        let sh = shared.clone();
        let watchdog = std::thread::Builder::new()
            .name("net-proxy-watchdog".into())
            .spawn(move || watch(&sh))
            .map_err(|e| format!("watchdog thread: {e}"))?;
        Ok(NetGuard { handle: NetHandle(shared), broker, watchdog: Some(watchdog) })
    }

    pub fn handle(&self) -> NetHandle {
        self.handle.clone()
    }

    /// Stop the watchdog, the proxy (that exact process) and the broker. Idempotent.
    pub fn stop(&mut self) -> Result<String, String> {
        let sh = &self.handle.0;
        sh.stop.store(true, Ordering::SeqCst);
        if let Some(w) = self.watchdog.take() {
            let _ = w.join();
        }
        let proxy = sh.proxy.lock().unwrap_or_else(|e| e.into_inner()).take();
        let ended = match proxy {
            Some(p) => p.terminate_and_wait(5).map(|()| format!("proxy (pid {}) stopped", p.pid)),
            None => Ok("proxy already stopped".to_string()),
        };
        self.broker.stop();
        // no traffic counts here: a normal run records nothing about the network
        let msg = format!("network broker stopped ({} proxy restart(s))", sh.restarts.load(Ordering::SeqCst));
        ended.map(|e| format!("{e}; {msg}"))
    }
}

impl Drop for NetGuard {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
