//! Host file access under the sandbox home (M009 Step 6b review). The sandbox can write there, so
//! everything the host reads or writes below it is treated as hostile: no path component may be a
//! reparse point (junction, symlink), a read has a size cap and refuses hard-linked files, a write
//! goes to a freshly created, randomly named temp file (`create_new`) that replaces the target by
//! rename (a folder in the target's place is moved aside first), and an
//! opened handle must resolve to a path under the base folder. Seeding runs before the sandbox
//! starts a process, so the check-then-open window is not reachable by sandbox code in the
//! launch flow; the handle check catches what slipped in anyway.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_RENAME_INFO, FileDispositionInfo,
    GetFileInformationByHandle, GetFinalPathNameByHandleW, SECURITY_IDENTIFICATION, SYNCHRONIZE, SetFileInformationByHandle,
};

/// Largest file the host reads from the sandbox home for seeding.
pub const MAX_SEED_FILE: u64 = 256 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// L5: every open carries SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION (std adds the PRESENT
/// bit), so a named-pipe or other server planted on the path can identify the host but never
/// impersonate it.
fn opts() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.security_qos_flags(SECURITY_IDENTIFICATION);
    o
}

fn check_one(p: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            Err(format!("{} is a link (reparse point)", p.display()))
        }
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {} ({e})", p.display())),
    }
}

/// `base` and every existing component of `path` below it must not be a reparse point.
pub fn check_no_links(base: &Path, path: &Path) -> Result<(), String> {
    let rel = path
        .strip_prefix(base)
        .map_err(|_| format!("{} is not under {}", path.display(), base.display()))?;
    let mut cur = base.to_path_buf();
    if !check_one(&cur)? {
        return Ok(());
    }
    for c in rel.components() {
        let Component::Normal(n) = c else {
            return Err(format!("{} has a `.` or `..` component", path.display()));
        };
        cur.push(n);
        if !check_one(&cur)? {
            break;
        }
    }
    Ok(())
}

/// Create `dir` (and `base`) one level at a time, refusing links at every level.
pub fn ensure_dir(base: &Path, dir: &Path) -> Result<(), String> {
    check_no_links(base, dir)?;
    let rel = dir
        .strip_prefix(base)
        .map_err(|_| format!("{} is not under {}", dir.display(), base.display()))?;
    let mut cur = base.to_path_buf();
    fs::create_dir_all(&cur).map_err(|e| format!("create {} ({e})", cur.display()))?;
    check_one(&cur)?;
    for c in rel.components() {
        cur.push(c);
        if !check_one(&cur)? {
            match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("create {} ({e})", cur.display())),
            }
            check_one(&cur)?;
        }
        if !fs::metadata(&cur).is_ok_and(|m| m.is_dir()) {
            return Err(format!("{} is not a folder", cur.display()));
        }
    }
    Ok(())
}

fn strip_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

/// The final path of an open handle must be inside `base` (after resolving links of `base`).
pub fn handle_under(f: &File, base: &Path) -> Result<(), String> {
    let mut buf = vec![0u16; 1024];
    let mut n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) };
    if n as usize > buf.len() {
        buf = vec![0u16; n as usize + 1];
        n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) };
    }
    if n == 0 || n as usize > buf.len() {
        return Err("cannot resolve the final path of the opened file".into());
    }
    let fin = String::from_utf16_lossy(&buf[..n as usize]);
    let canon = fs::canonicalize(base).map_err(|e| format!("cannot resolve {} ({e})", base.display()))?;
    let b = strip_verbatim(&canon.to_string_lossy()).trim_end_matches('\\').to_lowercase();
    let p = strip_verbatim(&fin).to_lowercase();
    if p == b || p.starts_with(&format!("{b}\\")) {
        Ok(())
    } else {
        Err(format!("the opened file resolves outside {} ({fin})", base.display()))
    }
}

fn link_count(f: &File) -> Result<u32, String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &raw mut info) } == 0 {
        return Err(format!("GetFileInformationByHandle: {}", crate::last_win32_error()));
    }
    Ok(info.nNumberOfLinks)
}

/// Read a text file below `base`. `Ok(None)` = absent. Errors (link on the path, hard link,
/// over `MAX_SEED_FILE`, not UTF-8, unreadable) mean: leave the file alone.
pub fn read_capped(base: &Path, file: &Path) -> Result<Option<String>, String> {
    Ok(open_and_read(base, file, 0)?.map(|(_, text)| text))
}

/// The `read_capped` rules on a handle opened with `FILE_GENERIC_READ | extra_access`; the handle is
/// returned so the caller can act on exactly the file it has read.
fn open_and_read(base: &Path, file: &Path, extra_access: u32) -> Result<Option<(File, String)>, String> {
    check_no_links(base, file)?;
    let mut f = match opts().read(true).access_mode(FILE_GENERIC_READ | extra_access).open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read it ({e})")),
    };
    handle_under(&f, base)?;
    let meta = f.metadata().map_err(|e| format!("cannot read it ({e})"))?;
    if !meta.is_file() {
        return Err("it is not a regular file".into());
    }
    if meta.len() > MAX_SEED_FILE {
        return Err(format!("it is larger than {} KiB ({} bytes)", MAX_SEED_FILE / 1024, meta.len()));
    }
    if link_count(&f)? > 1 {
        return Err("it has more than one hard link".into());
    }
    let mut bytes = Vec::new();
    (&mut f).take(MAX_SEED_FILE + 1).read_to_end(&mut bytes).map_err(|e| format!("cannot read it ({e})"))?;
    if bytes.len() as u64 > MAX_SEED_FILE {
        return Err("it grew beyond the size cap while it was read".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "it is not valid UTF-8".to_string())?;
    Ok(Some((f, text)))
}

/// The folder `dir` (below `base`) opened as a handle, itself not a link and resolving under `base`.
fn open_dir_checked(base: &Path, dir: &Path) -> Result<File, String> {
    let d = opts()
        .access_mode(FILE_LIST_DIRECTORY | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
        .map_err(|e| format!("open {} ({e})", dir.display()))?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(d.as_raw_handle(), &raw mut info) } == 0 {
        return Err(format!("GetFileInformationByHandle: {}", crate::last_win32_error()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("{} is a link (reparse point)", dir.display()));
    }
    handle_under(&d, base)?;
    Ok(d)
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationFile(h: windows_sys::Win32::Foundation::HANDLE, iosb: *mut IoStatusBlock, info: *const std::ffi::c_void, len: u32, class: i32) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

/// NT `FileRenameInformation` (same layout as FILE_RENAME_INFO). Called directly because
/// SetFileInformationByHandle turns the bare name into a full DOS path, which the kernel refuses
/// together with a RootDirectory handle.
const FILE_RENAME_INFORMATION_CLASS: i32 = 10;

/// L5: rename the open file `f` to `name` inside the open folder `dir` (replacing an existing file),
/// by handle: no path of either side is looked up again.
fn rename_by_handle(f: &File, dir: &File, name: &std::ffi::OsStr) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty() || wide.iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/') || c == 0) {
        return Err("bad file name".into());
    }
    let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = head + (wide.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        (*info).Anonymous.ReplaceIfExists = 1;
        (*info).RootDirectory = dir.as_raw_handle();
        (*info).FileNameLength = (wide.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), wide.len());
    }
    let mut iosb = IoStatusBlock { status: 0, information: 0 };
    let st = unsafe {
        NtSetInformationFile(f.as_raw_handle(), &raw mut iosb, info.cast_const().cast(), size as u32, FILE_RENAME_INFORMATION_CLASS)
    };
    if st < 0 {
        return Err(crate::format_win32_error(unsafe { RtlNtStatusToDosError(st) }));
    }
    Ok(())
}

/// L5: delete the open file `f` by handle (it was opened with DELETE access).
fn delete_by_handle(f: &File) -> Result<(), String> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 { Err(crate::last_win32_error()) } else { Ok(()) }
}

/// Folders that were moved out of the way of code-sbx's own files (see `write_atomic`).
static MOVED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The notes about folders moved aside since the last call (file names only, no paths).
pub fn take_moved_notes() -> Vec<String> {
    std::mem::take(&mut *MOVED.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// `<name>.code-sbx.tmp` (legacy) or `<name>.<16 lowercase hex>.code-sbx.tmp`.
fn is_temp_name(entry: &str, name: &str) -> bool {
    let Some(rest) = entry.strip_prefix(name).and_then(|r| r.strip_suffix(".code-sbx.tmp")) else {
        return false;
    };
    rest.is_empty()
        || rest.strip_prefix('.').is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Best effort: delete leftover temp files of `name` in `dir`. Only regular files; folders and
/// links are left alone. Opened without following links, checked under `base`, deleted by handle.
fn clean_leftovers(base: &Path, dir: &Path, name: &str) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if !is_temp_name(&e.file_name().to_string_lossy(), name) {
            continue;
        }
        let p = e.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        let Ok(f) = opts().read(true).access_mode(DELETE | SYNCHRONIZE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p) else {
            continue;
        };
        if handle_under(&f, base).is_ok() {
            let _ = delete_by_handle(&f);
        }
    }
}

/// `YYYYMMDD-HHMMSS` in local time.
fn compact_stamp() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

/// If `file` is a real folder (not a link), rename it by handle to `<name>.blocked-<stamp>` in `dir_h`
/// and record a note. Its contents stay untouched.
fn move_blocking_folder(base: &Path, dir: &Path, dir_h: &File, file: &Path, name: &std::ffi::OsStr) -> Result<(), String> {
    let Ok(m) = fs::symlink_metadata(file) else { return Ok(()) };
    if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(());
    }
    let h = opts()
        .access_mode(DELETE | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(file)
        .map_err(|e| format!("open {} ({e})", file.display()))?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h.as_raw_handle(), &raw mut info) } == 0 {
        return Err(format!("GetFileInformationByHandle: {}", crate::last_win32_error()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("{} is a link (reparse point)", file.display()));
    }
    handle_under(&h, base)?;
    let stamp = compact_stamp();
    let mut new_name = format!("{}.blocked-{stamp}", name.to_string_lossy());
    if fs::symlink_metadata(dir.join(&new_name)).is_ok() {
        new_name = format!("{new_name}-{}", crate::ide_server::random_hex(2)?);
    }
    rename_by_handle(&h, dir_h, std::ffi::OsStr::new(&new_name))
        .map_err(|e| format!("cannot move the folder in the place of {} aside ({e})", name.to_string_lossy()))?;
    MOVED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(format!(
        "sandbox home: a folder was in the place of code-sbx's own file {}; moved aside to {new_name}",
        name.to_string_lossy()
    ));
    Ok(())
}

/// Write `text` to `file` below `base`. Leftover temp files of earlier runs (regular files only) are
/// removed best effort; a real folder in the place of the target is moved aside to
/// `<name>.blocked-<stamp>`. The text goes to a fresh `<name>.<16 hex>.code-sbx.tmp` (`create_new`,
/// up to 3 tries), handle check, then rename over the target by handle into the checked folder
/// handle (L5). Folders and links at temp names are never touched.
pub fn write_atomic(base: &Path, file: &Path, text: &str) -> Result<(), String> {
    let dir = file.parent().ok_or_else(|| format!("{} has no parent folder", file.display()))?;
    ensure_dir(base, dir)?;
    check_no_links(base, file)?;
    let name = file.file_name().ok_or_else(|| format!("{} has no file name", file.display()))?;
    let dir_h = open_dir_checked(base, dir)?;
    clean_leftovers(base, dir, &name.to_string_lossy());
    move_blocking_folder(base, dir, &dir_h, file, name)?;
    let mut created = None;
    let mut tmp: PathBuf = PathBuf::new();
    let result = (|| {
        let mut f = None;
        for _ in 0..3 {
            tmp = dir.join(format!("{}.{}.code-sbx.tmp", name.to_string_lossy(), crate::ide_server::random_hex(8)?));
            match opts().write(true).access_mode(FILE_GENERIC_WRITE | DELETE).create_new(true).open(&tmp) {
                Ok(h) => {
                    f = Some(h);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("create {} ({e})", tmp.display())),
            }
        }
        let mut f = f.ok_or_else(|| format!("create {}: no free temp name", dir.display()))?;
        created = f.try_clone().ok();
        handle_under(&f, base)?;
        f.write_all(text.as_bytes()).map_err(|e| format!("write {} ({e})", tmp.display()))?;
        rename_by_handle(&f, &dir_h, name).map_err(|e| format!("rename {} -> {} ({e})", tmp.display(), file.display()))
    })();
    if result.is_err() {
        // the temp file we created, by handle (never a file someone put at that path later)
        if let Some(f) = created {
            let _ = delete_by_handle(&f);
        }
    }
    result
}

/// Remove `file` below `base` only when its text passes `owned` (read with the `read_capped` rules).
/// `Ok(None)` = absent, `Ok(Some(false))` = not ours (left alone), `Ok(Some(true))` = removed.
/// The file is removed through the same handle it was read and checked with (L5).
pub fn remove_if_owned(base: &Path, file: &Path, owned: impl Fn(&str) -> bool) -> Result<Option<bool>, String> {
    let Some((f, text)) = open_and_read(base, file, DELETE)? else {
        return Ok(None);
    };
    if !owned(&text) {
        return Ok(Some(false));
    }
    delete_by_handle(&f).map_err(|e| format!("cannot remove it ({e})"))?;
    Ok(Some(true))
}

/// Append one line to `file` below `base` (the folder is created link-safe).
pub fn append_line(base: &Path, file: &Path, line: &str) -> Result<(), String> {
    let dir = file.parent().ok_or_else(|| format!("{} has no parent folder", file.display()))?;
    ensure_dir(base, dir)?;
    check_no_links(base, file)?;
    let mut f = opts()
        .create(true)
        .append(true)
        .open(file)
        .map_err(|e| format!("open {} ({e})", file.display()))?;
    handle_under(&f, base)?;
    if link_count(&f)? > 1 {
        return Err(format!("{} has more than one hard link", file.display()));
    }
    writeln!(f, "{line}").map_err(|e| format!("write {} ({e})", file.display()))
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::Path;
    use std::process::Command;

    /// A junction `link` -> `target` (works without elevation).
    pub fn junction(link: &Path, target: &Path) -> bool {
        Command::new(crate::system32_dir().join("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::junction;
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::current_dir().unwrap().join(".tmp").join(format!("safefs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn plain_paths_work_and_oversize_or_hardlinked_files_are_refused() {
        let root = scratch("plain");
        let base = root.join("home");
        let f = base.join("a").join("b.txt");
        write_atomic(&base, &f, "hi").unwrap();
        assert_eq!(read_capped(&base, &f).unwrap().as_deref(), Some("hi"));
        assert_eq!(read_capped(&base, &base.join("none.txt")).unwrap(), None);
        write_atomic(&base, &f, "again").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "again");
        assert!(!base.join("a").join("b.txt.code-sbx.tmp").exists());

        let big = base.join("big.txt");
        fs::write(&big, vec![b'x'; MAX_SEED_FILE as usize + 1]).unwrap();
        assert!(read_capped(&base, &big).unwrap_err().contains("larger than"));
        fs::write(&big, vec![b'x'; MAX_SEED_FILE as usize]).unwrap();
        assert!(read_capped(&base, &big).is_ok(), "exactly the cap is fine");

        let bad = base.join("bin.txt");
        fs::write(&bad, [0xFF, 0xFE, 0x00]).unwrap();
        assert!(read_capped(&base, &bad).unwrap_err().contains("UTF-8"));

        let hard = base.join("hard.txt");
        fs::hard_link(&f, &hard).unwrap();
        assert!(read_capped(&base, &hard).unwrap_err().contains("hard link"));
        assert!(read_capped(&base, &f).unwrap_err().contains("hard link"));

        // a stale temp file (even a directory-less leftover) does not block the write
        let g = base.join("g.txt");
        fs::write(base.join("g.txt.code-sbx.tmp"), "stale").unwrap();
        write_atomic(&base, &g, "new").unwrap();
        assert_eq!(fs::read_to_string(&g).unwrap(), "new");
        assert!(check_no_links(&base, &root.join("elsewhere")).is_err());

        // remove_if_owned: absent, not ours (kept), ours (removed), hard-linked (refused, kept)
        let r = base.join("r.md");
        assert_eq!(remove_if_owned(&base, &r, |_| true).unwrap(), None);
        fs::write(&r, "user text").unwrap();
        assert_eq!(remove_if_owned(&base, &r, |t| t.starts_with("ours")).unwrap(), Some(false));
        assert_eq!(fs::read_to_string(&r).unwrap(), "user text");
        fs::write(&r, "ours v1").unwrap();
        assert_eq!(remove_if_owned(&base, &r, |t| t.starts_with("ours")).unwrap(), Some(true));
        assert!(!r.exists());
        fs::write(&r, "ours v1").unwrap();
        fs::hard_link(&r, base.join("r2.md")).unwrap();
        assert!(remove_if_owned(&base, &r, |_| true).unwrap_err().contains("hard link"));
        assert!(r.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_at_the_legacy_temp_name_does_not_block_the_write() {
        let root = scratch("legacytmp");
        let base = root.join("home");
        let planted = base.join("lt.txt.code-sbx.tmp");
        fs::create_dir_all(&planted).unwrap();
        fs::write(planted.join("in.txt"), "keep").unwrap();
        write_atomic(&base, &base.join("lt.txt"), "new text").unwrap();
        assert_eq!(fs::read_to_string(base.join("lt.txt")).unwrap(), "new text");
        assert_eq!(fs::read_to_string(planted.join("in.txt")).unwrap(), "keep");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_at_the_target_name_is_moved_aside() {
        let root = scratch("blocked");
        let base = root.join("home");
        let target = base.join("blk-target.cfg");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("in.txt"), "keep").unwrap();
        write_atomic(&base, &target, "the text").unwrap();
        assert!(target.is_file());
        assert_eq!(fs::read_to_string(&target).unwrap(), "the text");
        let moved: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("blk-target.cfg.blocked-"))
            .collect();
        assert_eq!(moved.len(), 1);
        assert_eq!(fs::read_to_string(moved[0].path().join("in.txt")).unwrap(), "keep");
        let notes: Vec<_> = take_moved_notes().into_iter().filter(|n| n.contains("blk-target.cfg")).collect();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("moved aside to blk-target.cfg.blocked-"));
        assert!(!notes[0].contains(&*base.to_string_lossy()) && !notes[0].contains('\\'));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leftover_temp_files_are_removed_but_folders_are_left_alone() {
        let root = scratch("leftover");
        let base = root.join("home");
        fs::create_dir_all(&base).unwrap();
        let (a, b) = (base.join("lo.txt.code-sbx.tmp"), base.join("lo.txt.0123456789abcdef.code-sbx.tmp"));
        let d = base.join("lo.txt.fedcba9876543210.code-sbx.tmp");
        fs::write(&a, "x").unwrap();
        fs::write(&b, "x").unwrap();
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("in.txt"), "keep").unwrap();
        write_atomic(&base, &base.join("lo.txt"), "t").unwrap();
        assert!(!a.exists() && !b.exists());
        assert_eq!(fs::read_to_string(d.join("in.txt")).unwrap(), "keep");
        assert!(is_temp_name("n.code-sbx.tmp", "n") && is_temp_name("n.0123456789abcdef.code-sbx.tmp", "n"));
        assert!(!is_temp_name("n.0123456789ABCDEF.code-sbx.tmp", "n") && !is_temp_name("n.123.code-sbx.tmp", "n"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rename_and_delete_go_through_the_checked_handles() {
        let root = scratch("handles");
        let base = root.join("home");
        let f = base.join("x").join("t.txt");
        let tmp = base.join("x").join("t.txt.code-sbx.tmp");
        write_atomic(&base, &f, "one").unwrap();
        write_atomic(&base, &f, "two").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "two");
        assert!(!tmp.exists());

        // the target is held open without delete sharing: the replace fails, our temp file is removed
        // by its handle and the old text stays; the remove fails the same way and keeps the file
        let held = OpenOptions::new()
            .read(true)
            .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
            .open(&f)
            .unwrap();
        assert!(write_atomic(&base, &f, "three").unwrap_err().contains("rename"));
        assert!(!tmp.exists());
        assert_eq!(fs::read_to_string(&f).unwrap(), "two");
        assert!(remove_if_owned(&base, &f, |_| true).is_err());
        assert!(f.exists());
        drop(held);
        assert_eq!(remove_if_owned(&base, &f, |t| t == "two").unwrap(), Some(true));
        assert!(!f.exists());
        // a file name with a separator never reaches the rename
        let d = open_dir_checked(&base, &base.join("x")).unwrap();
        fs::write(base.join("x").join("s.txt"), "s").unwrap();
        let s = opts().read(true).access_mode(FILE_GENERIC_READ | DELETE).open(base.join("x").join("s.txt")).unwrap();
        assert!(rename_by_handle(&s, &d, std::ffi::OsStr::new(r"..\escape.txt")).is_err());
        assert!(!base.join("escape.txt").exists());
        drop((s, d));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_junction_at_any_component_is_refused_and_nothing_outside_is_written() {
        let root = scratch("junction");
        let (base, outside) = (root.join("home"), root.join("outside"));
        fs::create_dir_all(base.join("real")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "outside").unwrap();

        // (1) the base itself is a junction
        let base_link = root.join("home-link");
        assert!(junction(&base_link, &outside), "mklink /J must work for the test");
        assert!(write_atomic(&base_link, &base_link.join("f.txt"), "x").is_err());
        assert!(read_capped(&base_link, &base_link.join("secret.txt")).is_err());
        assert!(ensure_dir(&base_link, &base_link.join("sub")).is_err());
        assert!(!outside.join("f.txt").exists() && !outside.join("sub").exists());

        // (2) a middle component, (3) the last component (folder), each pointing outside
        assert!(junction(&base.join("mid"), &outside));
        for p in [base.join("mid").join("f.txt"), base.join("mid").join("deeper").join("f.txt")] {
            assert!(write_atomic(&base, &p, "x").unwrap_err().contains("link"), "{}", p.display());
            assert!(read_capped(&base, &p).is_err());
            assert!(append_line(&base, &p, "x").is_err());
        }
        fs::write(outside.join("ours.md"), "ours").unwrap();
        assert!(remove_if_owned(&base, &base.join("mid").join("ours.md"), |_| true).unwrap_err().contains("link"));
        assert!(outside.join("ours.md").exists(), "nothing removed through the link");
        fs::remove_file(outside.join("ours.md")).unwrap();
        assert!(junction(&base.join("last"), &outside));
        assert!(ensure_dir(&base, &base.join("last")).is_err());
        assert!(read_capped(&base, &base.join("last")).is_err());

        // (4) a junction that points at another place inside the base is refused too
        assert!(junction(&base.join("inner"), &base.join("real")));
        assert!(write_atomic(&base, &base.join("inner").join("f.txt"), "x").is_err());
        assert!(!base.join("real").join("f.txt").exists());

        // (5) the target file itself is a symlink (needs a privilege; skipped when not allowed)
        let target_file = outside.join("secret.txt");
        let file_link = base.join("flink.txt");
        if std::os::windows::fs::symlink_file(&target_file, &file_link).is_ok() {
            assert!(read_capped(&base, &file_link).is_err());
            assert!(write_atomic(&base, &file_link, "x").is_err());
        } else {
            println!("file symlink not allowed for the test user: skipped");
        }
        assert_eq!(fs::read_to_string(outside.join("secret.txt")).unwrap(), "outside");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1, "nothing was created outside");

        // clean up the junctions without touching their targets
        for l in [&base_link, &base.join("mid"), &base.join("last"), &base.join("inner")] {
            let _ = fs::remove_dir(l);
        }
        let _ = fs::remove_dir_all(&root);
    }
}
