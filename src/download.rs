use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, GetLastError};
use windows_sys::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR, ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_CONNECTION_ERROR,
    ERROR_WINHTTP_NAME_NOT_RESOLVED, ERROR_WINHTTP_TIMEOUT, ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
    WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle,
    WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
};

/// H5: the extra text for a connection failure: the internet could not be reached (directly or through the
/// Windows proxy setting), and company proxies are not supported for the agents yet. Empty for other errors.
pub fn connection_hint(code: u32, host: &str) -> String {
    match code {
        ERROR_WINHTTP_NAME_NOT_RESOLVED
        | ERROR_WINHTTP_CANNOT_CONNECT
        | ERROR_WINHTTP_TIMEOUT
        | ERROR_WINHTTP_CONNECTION_ERROR
        | ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR
        | ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT => format!(
            ". code-sbx could not reach {host} over the internet (directly or through the Windows proxy \
             setting). Check the internet connection. Note: company proxies are not supported for the agents \
             inside code-sbx yet; code-sbx needs a direct internet connection"
        ),
        _ => String::new(),
    }
}
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM, BCryptCloseAlgorithmProvider,
    BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
    BCryptOpenAlgorithmProvider,
};

use crate::{last_win32_error, to_wide};

#[derive(Debug, Clone, Copy)]
pub struct RuntimeAsset {
    pub name: &'static str,
    pub version: &'static str,
    pub filename: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    pub license: &'static str,
}

pub const PYTHON_ASSET: RuntimeAsset = RuntimeAsset {
    name: "Python (python-build-standalone)",
    version: "3.12.16+20261124",
    filename: "cpython-3.12.16+20261124-x86_64-pc-windows-msvc-install_only_stripped.tar.gz",
    url: "https://github.com/astral-sh/python-build-standalone/releases/download/20261124/cpython-3.12.16%2B20261124-x86_64-pc-windows-msvc-install_only_stripped.tar.gz",
    sha256: "96694b50dcfde13d56e40346ddaa552a9cd650290e9b933cecf83c1d82226960",
    license: "PSF + bundled third-party notices (incl. OpenSSL, MS CRT)",
};

pub const MINGIT_ASSET: RuntimeAsset = RuntimeAsset {
    name: "MinGit busybox (Git for Windows)",
    version: "2.56.1.windows.1",
    filename: "MinGit-2.56.1-busybox-64-bit.zip",
    url: "https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-busybox-64-bit.zip",
    sha256: "baa40c1b8d5897826f47c2b819156553b89833bc52cb42cdfca7d1f0faeed34a",
    license: "GPLv2",
};

pub const RIPGREP_ASSET: RuntimeAsset = RuntimeAsset {
    name: "ripgrep",
    version: "16.0.0",
    filename: "ripgrep-16.0.0-x86_64-pc-windows-msvc.zip",
    url: "https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/ripgrep-16.0.0-x86_64-pc-windows-msvc.zip",
    sha256: "f418ae83e63046a94a7b5f3a44bf3a169f66e689164856ecee02547131c73931",
    license: "MIT / Unlicense",
};

/// npm (M022 1b): the registry tarball, root `package\`; setup installs that folder as `tools\npm\` (run by our node,
/// see `npmshim`). SHA-256 confirmed by the PM from the registry download.
pub const NPM_ASSET: RuntimeAsset = RuntimeAsset {
    name: "npm",
    version: "12.2.3",
    filename: "npm-12.2.3.tgz",
    url: "https://registry.npmjs.org/npm/-/npm-12.2.3.tgz",
    sha256: "fa0711dd513fa1386bbad3962a292cb813461cb57dedf07d6eb7efe76dffe897",
    license: "Artistic-2.0",
};

/// Marker for a component whose SHA-256 pin has not been recorded yet.
/// `setup` refuses any asset whose `sha256` is not a 64-digit hex string ("pin missing").
pub const PIN_MISSING: &str = "TODO-PIN-MISSING";

impl RuntimeAsset {
    pub fn is_pinned(&self) -> bool {
        self.sha256.len() == 64 && self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

/// Our own Node build (H10; skttr87/node-builder release v24.22.3-codesbx2, S15n/S16).
/// Cached under a version-specific name; the release asset itself is called `node.exe`.
pub const NODE_ASSET: RuntimeAsset = RuntimeAsset {
    name: "Node.js runtime (code-sbx build, not an official Node.js release)",
    version: "v24.22.3-codesbx2",
    filename: "node-v24.22.3-codesbx2.exe",
    url: "https://github.com/skttr87/node-builder/releases/download/v24.22.3-codesbx2/node.exe",
    sha256: "7d8a5bf90b1dbef526a0b68ffd1621a3d17a0d76a256906a28a61807dc0f5c1f",
    license: "MIT (Node.js)",
};

/// Node `LICENSE` of the same release (hash from the release `SHA256SUMS`, S15n).
/// Installed by setup as `tools\node\LICENSE` next to `node.exe` (H10).
pub const NODE_LICENSE_ASSET: RuntimeAsset = RuntimeAsset {
    name: "Node.js LICENSE (code-sbx build)",
    version: "v24.22.3-codesbx2",
    filename: "node-v24.22.3-codesbx2-LICENSE",
    url: "https://github.com/skttr87/node-builder/releases/download/v24.22.3-codesbx2/LICENSE",
    sha256: "5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace",
    license: "MIT (Node.js)",
};

/// VSCodium reh-web server archive (S10 recorded hash = published `.sha256`). The desktop VSCodium
/// zip is no longer used (removed in M009 Step 5).
pub const REH_ASSET: RuntimeAsset = RuntimeAsset {
    name: "VSCodium reh-web server",
    version: "1.143.17232",
    filename: "vscodium-reh-web-win32-x64-1.143.17232.tar.gz",
    url: "https://github.com/VSCodium/vscodium/releases/download/1.143.17232/vscodium-reh-web-win32-x64-1.143.17232.tar.gz",
    sha256: "391348e8fcecce9a6a14907d9663d5d0a67726abb2a001a71aaabe2616613489",
    license: "MIT",
};

/// Microsoft.Web.WebView2 NuGet package (H15, S15n). Only the x64 loader and its licence are used.
pub const WEBVIEW2_ASSET: RuntimeAsset = RuntimeAsset {
    name: "Microsoft WebView2 loader (NuGet Microsoft.Web.WebView2)",
    version: "1.0.4314.35",
    filename: "microsoft.web.webview2.1.0.4314.35.nupkg",
    url: "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/1.0.4314.35",
    sha256: "90778deb1b77e36292828b4b5833c9255c27533f40e0ddd55891ae718944edc4",
    license: "Microsoft BSD-style",
};

/// SHA-256 of `build\native\x64\WebView2Loader.dll` inside the 1.0.4314.35 package (S15n).
pub const WEBVIEW2_LOADER_SHA256: &str =
    "d3fce90bdeecb08596e377dea6a316354dd8949e32ff09b89d51be00c14e21b6";

struct WinHttpHandle(*mut c_void);

impl WinHttpHandle {
    fn from_raw(h: *mut c_void, context: &str) -> Result<Self, String> {
        if h.is_null() {
            Err(format!("{context} failed: {}", last_win32_error()))
        } else {
            Ok(Self(h))
        }
    }

    fn as_raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct BCryptAlgGuard(BCRYPT_ALG_HANDLE);
impl Drop for BCryptAlgGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct BCryptHashGuard(BCRYPT_HASH_HANDLE);
impl Drop for BCryptHashGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                BCryptDestroyHash(self.0);
            }
        }
    }
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("only https:// URLs are supported: `{url}`"))?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL `{url}`"))?;
            (h.to_string(), parsed)
        }
        None => (host_port.to_string(), INTERNET_DEFAULT_HTTPS_PORT),
    };
    if host.is_empty() {
        return Err(format!("empty host in URL `{url}`"));
    }
    Ok((host, port, path))
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// Compute the lowercase hex SHA-256 digest of `path` using Windows BCrypt.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("open(`{}`) for SHA-256 failed: {e}", path.display()))?;
    sha256_reader(&mut file, path)
}

/// SHA-256 (lowercase hex) of everything `file` still has to read; `path` is for messages only.
fn sha256_reader(file: &mut File, path: &Path) -> Result<String, String> {
    let mut alg: BCRYPT_ALG_HANDLE = null_mut();
    let status = unsafe {
        BCryptOpenAlgorithmProvider(&raw mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0)
    };
    if status != 0 {
        return Err(format!(
            "BCryptOpenAlgorithmProvider(SHA256) failed: 0x{status:08X}"
        ));
    }
    let _alg_guard = BCryptAlgGuard(alg);

    let mut hash: BCRYPT_HASH_HANDLE = null_mut();
    let status_h =
        unsafe { BCryptCreateHash(alg, &raw mut hash, null_mut(), 0, null(), 0, 0) };
    if status_h != 0 {
        return Err(format!("BCryptCreateHash failed: 0x{status_h:08X}"));
    }
    let _hash_guard = BCryptHashGuard(hash);

    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read(`{}`) for SHA-256 failed: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let st = unsafe { BCryptHashData(hash, buf.as_ptr(), n as u32, 0) };
        if st != 0 {
            return Err(format!("BCryptHashData failed: 0x{st:08X}"));
        }
    }

    let mut digest = [0u8; 32];
    let st_fin = unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), digest.len() as u32, 0) };
    if st_fin != 0 {
        return Err(format!("BCryptFinishHash failed: 0x{st_fin:08X}"));
    }

    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// Verify that `path` matches `expected_hex` SHA-256.
pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let actual = sha256_file(path)?;
    if !constant_time_eq_hex(&actual, expected_hex) {
        return Err(format!(
            "SHA-256 mismatch for `{}`: expected `{}`, got `{}`",
            path.display(),
            expected_hex.to_ascii_lowercase(),
            actual
        ));
    }
    Ok(())
}

/// Open `archive` for reading with read sharing only: while the handle is open nobody can write,
/// rename or delete the file (or rename a folder above it).
fn open_share_read_only(archive: &Path) -> Result<File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(archive)
        .map_err(|e| format!("open(`{}`) without write/delete sharing failed: {e}", archive.display()))
}

/// M6: hash `archive` through a handle that denies write and delete sharing and extract it while
/// that handle is still open, so the archive cannot be swapped between the check and the extraction.
pub fn extract_verified(archive: &Path, expected_hex: &str, dest_dir: &Path) -> Result<(), String> {
    let mut lock = open_share_read_only(archive)?;
    let actual = sha256_reader(&mut lock, archive)?;
    if !constant_time_eq_hex(&actual, expected_hex) {
        return Err(format!(
            "SHA-256 mismatch for `{}` right before extraction: expected `{}`, got `{}`",
            archive.display(),
            expected_hex.to_ascii_lowercase(),
            actual
        ));
    }
    let r = extract_archive(archive, dest_dir);
    drop(lock);
    r
}

/// One progress line: `name: 12.3 / 45.6 MiB (27%)`; without a known total `name: 12.3 MiB`.
pub fn progress_line(name: &str, done: u64, total: Option<u64>) -> String {
    const MIB: f64 = 1_048_576.0;
    match total {
        Some(t) if t > 0 => format!(
            "{name}: {:.1} / {:.1} MiB ({}%)",
            done as f64 / MIB,
            t as f64 / MIB,
            (done.min(t) * 100 / t)
        ),
        _ => format!("{name}: {:.1} MiB", done as f64 / MIB),
    }
}

/// Download progress: one updating line (at most ~4 per second) when stdout is a console; when it is
/// redirected nothing is printed while downloading and only the final line follows (never a partial line).
struct Progress {
    name: String,
    total: Option<u64>,
    console: bool,
    last: Option<std::time::Instant>,
    shown: bool,
    /// The final line says (SHA-256 ok) only when the download is checked against a pin right here.
    pinned: bool,
}

impl Progress {
    fn new(name: &str, total: Option<u64>, pinned: bool) -> Self {
        use std::io::IsTerminal;
        Self { name: name.to_string(), total, console: std::io::stdout().is_terminal(), last: None, shown: false, pinned }
    }

    fn update(&mut self, done: u64) {
        if !self.console {
            return;
        }
        let now = std::time::Instant::now();
        if self.last.is_some_and(|l| now.duration_since(l) < std::time::Duration::from_millis(250)) {
            return;
        }
        self.last = Some(now);
        self.shown = true;
        print!("\r  {:<78}", progress_line(&self.name, done, self.total));
        let _ = std::io::stdout().flush();
    }

    /// End the line: the final text on success, a plain line break on failure.
    fn finish(&self, ok: bool) {
        if ok {
            let tail = if self.pinned { "done (SHA-256 ok)" } else { "done" };
            if self.console {
                println!("\r  {:<78}", format!("{}: {tail}", self.name));
            } else {
                println!("  {}: {tail}", self.name);
            }
        } else if self.shown {
            println!();
        }
    }
}

/// Retry decision: the text for a transient failure (WinHTTP timeout, name not resolved, cannot connect,
/// connection aborted or reset, invalid server response, or HTTP 5xx), else `None` (hash mismatch,
/// HTTP 4xx, certificate errors and everything else are final).
pub fn transient_label(win32: Option<u32>, http: Option<u32>) -> Option<String> {
    if let Some(c) = win32 {
        if matches!(c, 12002 | 12007 | 12029 | 12030 | 12031 | 12152) {
            return Some(c.to_string());
        }
    }
    http.filter(|s| (500..600).contains(s)).map(|s| format!("HTTP {s}"))
}

const RETRY_WAITS_SECS: [u64; 2] = [2, 5];

/// Download with up to 3 attempts (waits of 2 s and 5 s) for transient network errors; see
/// [`download_once`]. The final error is the last attempt's message.
pub fn download_verified(url: &str, dest: &Path, expected_sha256: &str, name: &str) -> Result<(), String> {
    download_retrying(url, dest, Some(expected_sha256), name, "code-sbx/0.1")
}

/// The same download without a pin (the caller checks the bytes afterwards) and with its own User-Agent;
/// used by update for the release JSON, SHA256SUMS and the zip.
pub fn download_file(url: &str, dest: &Path, name: &str, user_agent: &str) -> Result<(), String> {
    download_retrying(url, dest, None, name, user_agent)
}

fn download_retrying(url: &str, dest: &Path, expected_sha256: Option<&str>, name: &str, agent: &str) -> Result<(), String> {
    let attempts = RETRY_WAITS_SECS.len() + 1;
    for attempt in 1..=attempts {
        let transient = std::cell::RefCell::new(None::<String>);
        let Err(e) = download_once(url, dest, expected_sha256, name, agent, &transient) else {
            return Ok(());
        };
        match transient.into_inner() {
            Some(l) if attempt < attempts => {
                let wait = RETRY_WAITS_SECS[attempt - 1];
                // download_once already ended a console progress line with a newline
                println!("  {name}: network error ({l}), retrying in {wait} s (attempt {} of {attempts})", attempt + 1);
                std::thread::sleep(std::time::Duration::from_secs(wait));
            }
            _ => return Err(e),
        }
    }
    unreachable!("the last attempt returns")
}

fn download_once(
    url: &str,
    dest: &Path,
    expected_sha256: Option<&str>,
    name: &str,
    agent: &str,
    transient: &std::cell::RefCell<Option<String>>,
) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", parent.display()))?;
    }

    let part_path = dest.with_extension(format!(
        "{}.part",
        dest.extension().and_then(|e| e.to_str()).unwrap_or("bin")
    ));
    let _ = fs::remove_file(&part_path);

    let mut progress_slot: Option<Progress> = None;
    let res = (|| -> Result<(), String> {
        let (host, port, path) = parse_https_url(url)?;
        let agent_w = to_wide(agent);
        // H5: follow the Windows proxy setting (WPAD/PAC/manual, Windows 8.1+); older systems refuse the
        // access type with ERROR_INVALID_PARAMETER and get the netsh/WinHTTP default as before
        let open = |access| unsafe { WinHttpOpen(agent_w.as_ptr(), access, null(), null(), 0) };
        let mut raw = open(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY);
        if raw.is_null() && unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            raw = open(WINHTTP_ACCESS_TYPE_DEFAULT_PROXY);
        }
        let session = WinHttpHandle::from_raw(raw, "WinHttpOpen")?;

        let host_w = to_wide(&host);
        let connect = WinHttpHandle::from_raw(
            unsafe { WinHttpConnect(session.as_raw(), host_w.as_ptr(), port, 0) },
            "WinHttpConnect",
        )?;

        let verb_w = to_wide("GET");
        let path_w = to_wide(&path);
        let request = WinHttpHandle::from_raw(
            unsafe {
                WinHttpOpenRequest(
                    connect.as_raw(),
                    verb_w.as_ptr(),
                    path_w.as_ptr(),
                    null(),
                    null(),
                    null(),
                    WINHTTP_FLAG_SECURE,
                )
            },
            "WinHttpOpenRequest",
        )?;

        let ok_send = unsafe {
            WinHttpSendRequest(
                request.as_raw(),
                null(),
                0,
                null(),
                0,
                0,
                0,
            )
        };
        if ok_send == 0 {
            let code = unsafe { GetLastError() };
            *transient.borrow_mut() = transient_label(Some(code), None);
            return Err(format!("WinHttpSendRequest failed: {}{}", crate::format_win32_error(code), connection_hint(code, &host)));
        }

        let ok_recv = unsafe { WinHttpReceiveResponse(request.as_raw(), null_mut()) };
        if ok_recv == 0 {
            let code = unsafe { GetLastError() };
            *transient.borrow_mut() = transient_label(Some(code), None);
            return Err(format!(
                "WinHttpReceiveResponse failed: {}{}",
                crate::format_win32_error(code),
                connection_hint(code, &host)
            ));
        }

        let mut status_code = 0u32;
        let mut status_size = std::mem::size_of::<u32>() as u32;
        let ok_hdr = unsafe {
            WinHttpQueryHeaders(
                request.as_raw(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&raw mut status_code).cast(),
                &raw mut status_size,
                null_mut(),
            )
        };
        if ok_hdr == 0 {
            return Err(format!(
                "WinHttpQueryHeaders(STATUS_CODE) failed: {}",
                last_win32_error()
            ));
        }
        if status_code != 200 {
            *transient.borrow_mut() = transient_label(None, Some(status_code));
            return Err(format!("HTTP {status_code} downloading `{url}`"));
        }

        let mut total_len = 0u32;
        let mut len_size = std::mem::size_of::<u32>() as u32;
        let have_len = unsafe {
            WinHttpQueryHeaders(
                request.as_raw(),
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&raw mut total_len).cast(),
                &raw mut len_size,
                null_mut(),
            )
        } != 0;
        let progress = progress_slot.insert(Progress::new(name, have_len.then_some(u64::from(total_len)), expected_sha256.is_some()));
        let mut done_bytes = 0u64;

        let mut out_file = File::create(&part_path)
            .map_err(|e| format!("create(`{}`) failed: {e}", part_path.display()))?;

        loop {
            let mut avail = 0u32;
            if unsafe { WinHttpQueryDataAvailable(request.as_raw(), &raw mut avail) } == 0 {
                let code = unsafe { GetLastError() };
                *transient.borrow_mut() = transient_label(Some(code), None);
                return Err(format!("WinHttpQueryDataAvailable failed: {}", crate::format_win32_error(code)));
            }
            if avail == 0 {
                break;
            }
            let mut buf = vec![0u8; avail.min(65_536) as usize];
            let mut read = 0u32;
            if unsafe {
                WinHttpReadData(
                    request.as_raw(),
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &raw mut read,
                )
            } == 0
            {
                let code = unsafe { GetLastError() };
                *transient.borrow_mut() = transient_label(Some(code), None);
                return Err(format!("WinHttpReadData failed: {}", crate::format_win32_error(code)));
            }
            if read == 0 {
                break;
            }
            out_file
                .write_all(&buf[..read as usize])
                .map_err(|e| format!("write(`{}`) failed: {e}", part_path.display()))?;
            done_bytes += u64::from(read);
            progress.update(done_bytes);
        }
        out_file
            .flush()
            .map_err(|e| format!("flush(`{}`) failed: {e}", part_path.display()))?;
        drop(out_file);

        let verified = match expected_sha256 {
            Some(h) => verify_sha256(&part_path, h),
            None => Ok(()),
        };
        if verified.is_ok() {
            progress.finish(true);
        }
        verified?;
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
        fs::rename(&part_path, dest)
            .map_err(|e| format!("rename(`{}` -> `{}`) failed: {e}", part_path.display(), dest.display()))?;
        Ok(())
    })();

    if res.is_err() {
        if let Some(p) = &progress_slot {
            p.finish(false);
        }
        let _ = fs::remove_file(&part_path);
    }
    res
}

/// Extract a `.zip`, `.tar.gz` or `.tgz` archive (bsdtar detects the gzip) using `C:\Windows\System32\tar.exe -xf <archive> -C <dest>`.
pub fn extract_archive(archive: &Path, dest_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", dest_dir.display()))?;

    let tar_exe = crate::system32_dir().join("tar.exe");
    let out = Command::new(&tar_exe)
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .map_err(|e| format!("failed to execute `{}`: {e}", tar_exe.display()))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "tar.exe failed extracting `{}` into `{}` (exit {:?}): {}",
            archive.display(),
            dest_dir.display(),
            out.status.code(),
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn a_failed_connection_says_the_internet_was_not_reached_and_proxies_are_not_supported() {
        for code in [12007u32, 12029, 12002, 12030, 12178, 12167] {
            let h = connection_hint(code, "github.com");
            assert!(h.contains("could not reach github.com") && h.contains("company proxies are not supported"), "{code}: {h}");
        }
        // other errors (certificate, HTTP-level) get no proxy text
        for code in [12175u32, 12152, 5, 0] {
            assert_eq!(connection_hint(code, "github.com"), "", "{code}");
        }
        // this Windows accepts the automatic-proxy access type (no network needed to open a session)
        let agent = to_wide("code-sbx-test");
        let h = unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0) };
        assert!(!h.is_null(), "WinHttpOpen(AUTOMATIC_PROXY): {}", last_win32_error());
        unsafe { WinHttpCloseHandle(h) };
    }

    #[test]
    fn only_transient_network_errors_are_retried() {
        for c in [12002u32, 12007, 12029, 12030, 12031, 12152] {
            assert_eq!(transient_label(Some(c), None), Some(c.to_string()));
        }
        for c in [12175u32, 12045, 5, 0] {
            assert_eq!(transient_label(Some(c), None), None, "{c}");
        }
        assert_eq!(transient_label(None, Some(503)), Some("HTTP 503".to_string()));
        for s in [200u32, 301, 404, 403, 429] {
            assert_eq!(transient_label(None, Some(s)), None, "{s}");
        }
        assert_eq!(transient_label(None, None), None);
    }

    #[test]
    fn progress_lines_show_size_and_percent() {
        assert_eq!(progress_line("rg", 1_572_864, Some(3_145_728)), "rg: 1.5 / 3.0 MiB (50%)");
        assert_eq!(progress_line("rg", 2_097_152, None), "rg: 2.0 MiB");
        assert_eq!(progress_line("rg", 5, Some(0)), "rg: 0.0 MiB");
        assert_eq!(progress_line("rg", 9, Some(4)), "rg: 0.0 / 0.0 MiB (100%)");
    }

    #[test]
    fn bcrypt_sha256_matches_known_vector() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("sha256-test-{nanos}.bin"));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"abc").unwrap();

        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        verify_sha256(
            &p,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .expect("known SHA-256 vector");

        let err = verify_sha256(&p, &"0".repeat(64)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"));

        let _ = fs::remove_file(&p);
    }

    #[test]
    fn the_archive_cannot_be_changed_while_it_is_checked_and_extracted() {
        let dir = crate::env_host_tests::project_tmp(&format!("m6-archive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.tar");
        fs::write(&p, b"abc").unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        // while the check handle is open: no writer, no delete, no rename (of the file or its folder)
        let mut lock = open_share_read_only(&p).unwrap();
        assert_eq!(sha256_reader(&mut lock, &p).unwrap(), abc);
        assert_eq!(fs::OpenOptions::new().write(true).open(&p).unwrap_err().raw_os_error(), Some(32));
        assert!(fs::remove_file(&p).is_err());
        assert!(fs::rename(&p, dir.join("b.tar")).is_err());
        assert!(fs::rename(&dir, dir.with_extension("moved")).is_err());
        assert!(fs::read(&p).is_ok(), "readers (tar.exe) are still allowed");
        drop(lock);

        // a wrong hash stops before anything is extracted
        let out = dir.join("out");
        let err = extract_verified(&p, &"0".repeat(64), &out).unwrap_err();
        assert!(err.contains("right before extraction"), "{err}");
        assert!(!out.exists());
        // a file that is open for writing elsewhere cannot be checked at all
        let w = fs::OpenOptions::new().write(true).open(&p).unwrap();
        assert!(extract_verified(&p, abc, &out).unwrap_err().contains("without write/delete sharing"));
        drop(w);
    }
}
