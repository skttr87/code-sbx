//! R1 spike (host test, `#[ignore]`): which knobs close the OLE-clipboard-after-ConPTY-focus route WITHOUT LPAC.
//! Runs `spikes\r1\ole` as the launch probe inside a real session under each token/mitigation variant and prints
//! its diagnostics. Needs `spikes\r1\ole\target\release\r1-ole.exe`. No assertions: measurement only. Never reads
//! clipboard data.

use std::path::Path;

use crate::appcontainer::{disable_lpac_for_tests, ensure_appcontainer_profile, extra_caps_for_tests, mitigation_for_tests, no_internet_for_tests};
use crate::desktop::host_test_lock;
use crate::env_host_tests::{TmpGuard, project_tmp};
use crate::session::{Session, SessionOptions};
use crate::token::token_tweak_for_tests;

struct Variant {
    label: &'static str,
    no_lpac: bool,
    no_inet: bool,
    extra: &'static [&'static str],
    mit: u64,
    tweak: &'static str,
    child_mit: u64,
    focus: bool,
    selfole: bool,
}

const WIN32K: u64 = 1 << 28;
const EXTPOINT: u64 = 1 << 32;
const NOLOWLABEL: u64 = 1 << 56;
const MSONLY: u64 = 1 << 44;

fn v(label: &'static str) -> Variant {
    Variant { label, no_lpac: true, no_inet: true, extra: &[], mit: 0, tweak: "", child_mit: 0, focus: true, selfole: true }
}

/// All handles of the system as (pid, handle value, type index), via NtQuerySystemInformation(64) (host side).
fn handle_table() -> Vec<(usize, usize, u16)> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    type Qsi = unsafe extern "system" fn(u32, *mut std::ffi::c_void, u32, *mut u32) -> i32;
    unsafe {
        let m = GetModuleHandleW(crate::to_wide("ntdll.dll").as_ptr());
        let Some(f) = GetProcAddress(m, c"NtQuerySystemInformation".as_ptr().cast()) else { return Vec::new() };
        let f: Qsi = std::mem::transmute(f);
        let mut size = 8usize << 20;
        loop {
            let mut buf = vec![0u64; size / 8];
            let mut ret = 0u32;
            let st = f(64, buf.as_mut_ptr().cast(), size as u32, &raw mut ret);
            if st == 0xC000_0004u32 as i32 {
                size *= 2;
                continue;
            }
            if st != 0 {
                return Vec::new();
            }
            let base = buf.as_ptr().cast::<u8>();
            let n = *base.cast::<usize>();
            return (0..n)
                .map(|i| {
                    let e = base.add(16 + i * 40);
                    (*e.add(8).cast::<usize>(), *e.add(16).cast::<usize>(), *e.add(30).cast::<u16>())
                })
                .collect();
        }
    }
}

/// The object type index of "ALPC Port" (found through this process's own handles).
fn alpc_type_index() -> Option<u16> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    type Qo = unsafe extern "system" fn(*mut std::ffi::c_void, u32, *mut std::ffi::c_void, u32, *mut u32) -> i32;
    let me = std::process::id() as usize;
    unsafe {
        let m = GetModuleHandleW(crate::to_wide("ntdll.dll").as_ptr());
        let f: Qo = std::mem::transmute(GetProcAddress(m, c"NtQueryObject".as_ptr().cast())?);
        for (pid, h, ty) in handle_table() {
            if pid != me {
                continue;
            }
            let mut b = vec![0u64; 512];
            let mut r = 0u32;
            if f(h as *mut _, 2, b.as_mut_ptr().cast(), 4096, &raw mut r) == 0 {
                let base = b.as_ptr().cast::<u8>();
                let len = *base.cast::<u16>() as usize;
                let p = *base.add(8).cast::<*const u16>();
                if !p.is_null() && String::from_utf16_lossy(std::slice::from_raw_parts(p, len / 2)) == "ALPC Port" {
                    return Some(ty);
                }
            }
        }
    }
    None
}

fn alpc_counts(ty: u16) -> std::collections::BTreeMap<usize, i64> {
    let mut m = std::collections::BTreeMap::new();
    for (pid, _, t) in handle_table() {
        if t == ty {
            *m.entry(pid).or_insert(0i64) += 1;
        }
    }
    m
}

/// Watches the spike's output file for `MARK pre` / `MARK post` and diffs the per-process ALPC handle counts
/// of the whole system between the two (the server of the clipboard route gains a connection port).
fn watch_alpc(file: std::path::PathBuf, ty: u16) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut pre = None;
        while std::time::Instant::now() < end {
            let s = std::fs::read_to_string(&file).unwrap_or_default();
            if pre.is_none() && s.contains("MARK pre") {
                std::thread::sleep(std::time::Duration::from_millis(400));
                pre = Some(alpc_counts(ty));
            }
            if s.contains("MARK post") {
                std::thread::sleep(std::time::Duration::from_millis(400));
                let post = alpc_counts(ty);
                let pre = pre.unwrap_or_default();
                let mut d = Vec::new();
                for (pid, n) in &post {
                    let delta = n - pre.get(pid).copied().unwrap_or(0);
                    if delta != 0 {
                        d.push(format!("pid {pid}: {delta:+}"));
                    }
                }
                for (pid, n) in &pre {
                    if !post.contains_key(pid) {
                        d.push(format!("pid {pid}: -{n}"));
                    }
                }
                return d.join("; ");
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        "(no marks seen)".to_string()
    })
}
#[test]
#[ignore = "host: R1 clipboard-route measurement (real sessions)"]
fn host_r1_ole_matrix() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let spike = root.join("spikes").join("r1").join("ole").join("target").join("release").join("r1-ole.exe");
    assert!(spike.is_file(), "build spikes\\r1\\ole first");
    let out = root.join(".tmp").join("r1-out");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let (ac, _) = ensure_appcontainer_profile().expect("profile");
    let sid = ac.to_string_sid().unwrap();
    let ic = |args: &[&str]| {
        let o = std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output().unwrap();
        assert!(o.status.success(), "icacls {args:?}: {}", String::from_utf8_lossy(&o.stdout));
    };
    let dir = out.to_string_lossy().to_string();
    ic(&[&dir, "/grant", &format!("*{sid}:(OI)(CI)M")]);

    let top = project_tmp("r1-run");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();

    let only = std::env::var("R1_ONLY").unwrap_or_default();
    let mut vs: Vec<Variant> = vec![
        Variant { no_lpac: false, no_inet: false, ..v("A0 product LPAC control (focus)") },
        v("B0 non-LPAC V5 focus (leak baseline)"),
        Variant { focus: false, ..v("B1 non-LPAC V5 NO focus") },
        Variant { mit: WIN32K, ..v("M1 V5 + win32k lockdown on whole tree") },
        Variant { child_mit: WIN32K, ..v("M2 V5 + win32k lockdown on OLE child only") },
        Variant { mit: EXTPOINT, ..v("M3 V5 + extension-point disable whole tree") },
        Variant { child_mit: EXTPOINT | MSONLY | NOLOWLABEL, ..v("M4 V5 + extpoint+MS-signed-only+nolowlabel on child") },
        Variant { tweak: "maxpriv", ..v("T1 V5 + DISABLE_MAX_PRIVILEGE") },
        Variant { tweak: "il:untrusted", ..v("T2 V5 + integrity Untrusted") },
        Variant { tweak: "restrict:ac,S-1-1-0,S-1-5-12", ..v("T3 V5 + restricting SIDs ac,Everyone,RESTRICTED") },
        Variant { tweak: "restrict:ac", ..v("T4 V5 + restricting SID ac only") },
        Variant { tweak: "restrict:S-1-1-0,S-1-5-12", ..v("T5 V5 + restricting SIDs Everyone,RESTRICTED") },
        Variant { tweak: "restrict:S-1-1-0", ..v("T6 V5 + restricting SID Everyone only") },
        Variant { no_lpac: false, no_inet: true, extra: &["wk:PrivateNetworkClientServer"], ..v("L2 LPAC variant 2 (control, with focus)") },
    ];
    if !only.is_empty() {
        vs.retain(|x| only.split(',').any(|o| x.label.starts_with(o)));
    }
    for x in &vs {
        let tag = x.label.split(' ').next().unwrap();
        std::fs::write(
            out.join("cfg.txt"),
            format!("tag={tag}\nchild_mit={:x}\nfocus={}\nselfole={}\n", x.child_mit, u8::from(x.focus), u8::from(x.selfole)),
        )
        .unwrap();
        let _ = std::fs::remove_file(out.join(format!("r1-{tag}.txt")));
        disable_lpac_for_tests(x.no_lpac);
        no_internet_for_tests(x.no_inet);
        extra_caps_for_tests(x.extra);
        mitigation_for_tests(x.mit);
        token_tweak_for_tests(x.tweak);
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(spike.clone());
        let watcher = alpc_type_index().map(|ty| watch_alpc(out.join(format!("r1-{tag}.txt")), ty));
        let t = std::time::Instant::now();
        let (res, items) = Session::start_reporting(&opts);
        disable_lpac_for_tests(false);
        no_internet_for_tests(false);
        extra_caps_for_tests(&[]);
        mitigation_for_tests(0);
        token_tweak_for_tests("");
        println!("======== {} ({} ms) start={}", x.label, t.elapsed().as_millis(), res.as_ref().map(|_| "OK".to_string()).unwrap_or_else(|e| e.chars().take(160).collect()));
        for i in items.iter().filter(|i| !i.ok) {
            println!("   item FAIL {}: {}", i.name, i.detail.chars().take(200).collect::<String>());
        }
        if let Some(w) = watcher {
            println!("   ALPC handle delta across the OleGetClipboard call (system-wide, by pid): {}", w.join().unwrap_or_default());
        }
        println!("{}", std::fs::read_to_string(out.join(format!("r1-{tag}.txt"))).unwrap_or_else(|e| format!("(no output file: {e})")).trim_end());
        if let Ok(mut s) = res {
            let _ = s.teardown();
        }
    }
    ic(&[&dir, "/remove", &format!("*{sid}")]);
}
