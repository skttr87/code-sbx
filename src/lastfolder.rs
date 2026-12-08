//! The folder the IDE had open when the window closed (M009 acceptance fix 4).
//!
//! The window reports the URL of the IDE page (`?folder=/x:/prj1` or `?workspace=/x:/a.code-workspace`).
//! Everything read from that URL is untrusted page data: it is decoded, checked component by component
//! (a path on the workspace drive only: no `..`, no UNC, no other drive, no stream or device names) and
//! only a path RELATIVE to the mapped workspace root is stored, host-side in `data\last-folder.txt`
//! (the drive letter changes between launches, the root does not). On the next launch with the same
//! workspace root it is turned into the `?folder=` of the start URL after it was checked against the disk
//! again (exists, and its real path stays inside the workspace root, which rules out reparse-point
//! escapes). A missing or invalid entry is ignored. The open <folder> argument names the workspace ROOT (mapped to the\n//! drive), not the folder the IDE has open, so it does not stop the restore: the same root restores, another root\n//! opens at the drive root.

use std::path::{Path, PathBuf};

pub const LAST_FOLDER_FILE: &str = "last-folder.txt";
const FORMAT_LINE: &str = "code-sbx last-folder v1";
const MAX_REL_BYTES: usize = 1024;
const MAX_COMPONENTS: usize = 64;
const MAX_FILE_BYTES: u64 = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `?folder=`
    Folder,
    /// `?workspace=` (a `.code-workspace` file)
    Workspace,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::Workspace => "workspace",
        }
    }
}

/// What the IDE has open: a folder or a workspace file, as a path relative to the workspace root
/// (`/` separated, empty = the root itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: Kind,
    pub rel: String,
}

// ------------------------------------------------------------------ URL parsing

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict percent decoding (a `%` must be followed by two hex digits; the result must be UTF-8).
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = hex(*b.get(i + 1)?)?;
            let l = hex(*b.get(i + 2)?)?;
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent encoding for a query value: unreserved characters, `/` and `:` stay.
pub fn percent_encode_path(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'/' | b':') {
            o.push(c as char);
        } else {
            o.push_str(&format!("%{c:02X}"));
        }
    }
    o
}

/// The decoded value of the first query parameter `key` (query = after `?`, before `#`).
fn query_value(url: &str, key: &str) -> Option<String> {
    let no_frag = url.split('#').next()?;
    let (_, query) = no_frag.split_once('?')?;
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        // form decoding, as the server and URLSearchParams do: `+` is a space, `%2B` a plus sign
        (k == key).then(|| percent_decode(&v.replace('+', " "))).flatten()
    })
}

// ------------------------------------------------------------------ path rules

const DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3",
    "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn component_ok(c: &str) -> Result<(), &'static str> {
    if c.is_empty() {
        return Err("empty path part");
    }
    if c == "." || c == ".." {
        return Err("`.` or `..` in the path");
    }
    if c.chars().any(|ch| (ch as u32) < 0x20 || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/')) {
        return Err("a character that is not allowed in a file name");
    }
    if c.ends_with('.') || c.ends_with(' ') {
        return Err("a name ending in a dot or a space");
    }
    let stem = c.split('.').next().unwrap_or("").to_ascii_lowercase();
    if DEVICE_NAMES.contains(&stem.as_str()) {
        return Err("a device name");
    }
    Ok(())
}

/// `rel` as stored (no leading slash): every part checked. `""` is the root.
pub fn check_relative(rel: &str) -> Result<(), &'static str> {
    if rel.len() > MAX_REL_BYTES {
        return Err("path too long");
    }
    if rel.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() > MAX_COMPONENTS {
        return Err("too many path parts");
    }
    parts.iter().try_for_each(|p| component_ok(p))
}

/// The IDE's path value (`/x:/prj1/sub`) for the session drive `letter` as a relative path. UNC, other
/// drives, backslashes, `..`, device and stream names are refused.
pub fn clean_ide_path(raw: &str, letter: char) -> Result<String, &'static str> {
    if raw.len() > MAX_REL_BYTES + 8 {
        return Err("path too long");
    }
    if raw.contains('\\') {
        return Err("backslash in the path");
    }
    let p = raw.strip_prefix('/').unwrap_or(raw);
    let mut it = p.chars();
    let (Some(l), Some(':')) = (it.next(), it.next()) else { return Err("not a drive path") };
    if !l.eq_ignore_ascii_case(&letter) {
        return Err("another drive");
    }
    let rest = &p[2..];
    if rest.is_empty() || rest == "/" {
        return Ok(String::new());
    }
    let rest = rest.strip_prefix('/').ok_or("not a drive path")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    check_relative(rest)?;
    if rest.is_empty() {
        return Err("empty path part");
    }
    Ok(rest.to_string())
}

/// What the IDE URL says is open, for the session drive `letter`. `None`: not an IDE URL with a folder
/// or workspace, or the value is not acceptable (never trusted).
pub fn target_from_url(url: &str, letter: char) -> Option<Target> {
    for kind in [Kind::Folder, Kind::Workspace] {
        if let Some(v) = query_value(url, kind.key()) {
            let rel = clean_ide_path(&v, letter).ok()?;
            if kind == Kind::Workspace && !rel.to_ascii_lowercase().ends_with(".code-workspace") {
                return None;
            }
            return Some(Target { kind, rel });
        }
    }
    None
}

/// What an IDE page URL says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// a folder or workspace that passed the path rules
    Open(Target),
    /// neither `folder` nor `workspace` in the query: the IDE has nothing open (the root is stored)
    Nothing,
    /// a `folder`/`workspace` that is not acceptable: ignored, the stored value stays
    Invalid,
}

pub fn observe_url(url: &str, letter: char) -> Seen {
    if let Some(t) = target_from_url(url, letter) {
        return Seen::Open(t);
    }
    let no_frag = url.split('#').next().unwrap_or("");
    let has = |key: &str| no_frag.split_once('?').is_some_and(|(_, q)| q.split('&').any(|kv| kv.split('=').next() == Some(key)));
    if has("folder") || has("workspace") { Seen::Invalid } else { Seen::Nothing }
}

/// `folder=/x:/prj1` or `workspace=/x:/a.code-workspace` (encoded) for the start URL.
pub fn url_query(t: &Target, letter: char) -> String {
    let l = letter.to_ascii_lowercase();
    let path = if t.rel.is_empty() { format!("/{l}:/") } else { format!("/{l}:/{}", t.rel) };
    format!("{}={}", t.kind.key(), percent_encode_path(&path))
}

// ------------------------------------------------------------------ storage

fn norm_root(root: &Path) -> String {
    let c = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let s = c.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\').to_ascii_lowercase()
}

pub fn file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LAST_FOLDER_FILE)
}

fn render(root: &Path, t: &Target) -> String {
    format!("{FORMAT_LINE}\nroot={}\nkind={}\nrel={}\n", norm_root(root), t.kind.key(), t.rel)
}

/// Remember `t` for the workspace root `root` (host-side file below `data_dir`). Refuses an invalid path.
pub fn save(data_dir: &Path, root: &Path, t: &Target) -> Result<(), String> {
    check_relative(&t.rel).map_err(|e| format!("not stored: {e}"))?;
    std::fs::create_dir_all(data_dir).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", data_dir.display()))?;
    let f = file_path(data_dir);
    let tmp = data_dir.join(format!("{LAST_FOLDER_FILE}.tmp"));
    std::fs::write(&tmp, render(root, t)).map_err(|e| format!("write(`{}`) failed: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &f).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename to `{}` failed: {e}", f.display())
    })
}

/// The stored target when it belongs to this workspace root and is still valid on disk: the relative path
/// passes the path rules again, exists (a directory for a folder, a `.code-workspace` file for a workspace)
/// and its real path (links resolved) stays inside the root. Anything else is `None`.
pub fn load(data_dir: &Path, root: &Path) -> Option<Target> {
    let f = file_path(data_dir);
    if std::fs::metadata(&f).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(&f).ok()?;
    let mut lines = text.lines();
    if lines.next()? != FORMAT_LINE {
        return None;
    }
    let field = |l: Option<&str>, key: &str| l?.strip_prefix(key)?.strip_prefix('=').map(str::to_string);
    let stored_root = field(lines.next(), "root")?;
    let kind = match field(lines.next(), "kind")?.as_str() {
        "folder" => Kind::Folder,
        "workspace" => Kind::Workspace,
        _ => return None,
    };
    let rel = field(lines.next(), "rel")?;
    if stored_root != norm_root(root) || check_relative(&rel).is_err() {
        return None;
    }
    let t = Target { kind, rel };
    if t.rel.is_empty() {
        return (t.kind == Kind::Folder).then_some(t);
    }
    let full = root.join(t.rel.replace('/', "\\"));
    let real = std::fs::canonicalize(&full).ok()?;
    let real_root = std::fs::canonicalize(root).ok()?;
    let inside = real.starts_with(&real_root) && real != real_root;
    let ok_type = match t.kind {
        Kind::Folder => real.is_dir(),
        Kind::Workspace => real.is_file() && t.rel.to_ascii_lowercase().ends_with(".code-workspace"),
    };
    (inside && ok_type).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join(format!("lastfolder-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ide_paths_are_cleaned_to_a_relative_path() {
        assert_eq!(clean_ide_path("/x:/", 'X').as_deref(), Ok(""));
        assert_eq!(clean_ide_path("/x:", 'x').as_deref(), Ok(""));
        assert_eq!(clean_ide_path("/X:/prj1", 'X').as_deref(), Ok("prj1"));
        assert_eq!(clean_ide_path("/x:/prj1/", 'x').as_deref(), Ok("prj1"));
        assert_eq!(clean_ide_path("/x:/a b/c.d", 'x').as_deref(), Ok("a b/c.d"));
        assert_eq!(clean_ide_path("x:/prj1", 'x').as_deref(), Ok("prj1"), "the leading slash is optional");
        assert_eq!(clean_ide_path("/x:/Müller/ü", 'x').as_deref(), Ok("Müller/ü"));
    }

    #[test]
    fn escapes_and_foreign_paths_are_refused() {
        for bad in [
            "/x:/..",
            "/x:/../y",
            "/x:/a/../..",
            "/x:/a/./b",
            "/x:/a//b",
            "/y:/prj1",          // another drive
            "/c:/windows",       // another drive
            "//server/share/x",  // UNC
            "/server/share",
            "/x:\\prj1",         // backslash
            "/x:/a\\b",
            "/x:/a:stream",      // alternate data stream
            "/x:/con",           // device names
            "/x:/NUL.txt",
            "/x:/lpt1",
            "/x:/a.",            // trailing dot or space are folded by Windows
            "/x:/a ",
            "/x:/a?b",
            "/x:/a*",
            "/x:/a\u{1}b",
            "/",
            "",
            "x",
            "/xx:/a",
            "vscode-remote://localhost/x:/a",
        ] {
            assert!(clean_ide_path(bad, 'x').is_err(), "must be refused: {bad:?}");
        }
        assert!(clean_ide_path(&format!("/x:/{}", "a/".repeat(100)), 'x').is_err(), "too many parts");
        assert!(clean_ide_path(&format!("/x:/{}", "a".repeat(2000)), 'x').is_err(), "too long");
    }

    #[test]
    fn the_ide_url_gives_a_folder_or_a_workspace() {
        let t = |u: &str| target_from_url(u, 'x');
        assert_eq!(t("http://127.0.0.1:47613/?tkn=abc&folder=/x:/prj1"), Some(Target { kind: Kind::Folder, rel: "prj1".into() }));
        assert_eq!(t("http://127.0.0.1:47613/?folder=%2Fx%3A%2Fmy%20proj%2Fsub#frag"), Some(Target { kind: Kind::Folder, rel: "my proj/sub".into() }));
        assert_eq!(t("http://127.0.0.1:47613/?tkn=a&folder=/x:/"), Some(Target { kind: Kind::Folder, rel: String::new() }));
        // `+` is a space (form encoding, URLSearchParams), `%2B` is a plus sign
        assert_eq!(t("http://127.0.0.1:47613/?folder=/x:/my+proj%2Bb"), Some(Target { kind: Kind::Folder, rel: "my proj+b".into() }));
        assert_eq!(
            t("http://127.0.0.1:47613/?workspace=/x:/a/b.code-workspace"),
            Some(Target { kind: Kind::Workspace, rel: "a/b.code-workspace".into() })
        );
        // not a workspace file, bad escapes, nothing at all, a path that escapes
        assert_eq!(t("http://127.0.0.1:47613/?workspace=/x:/a/b.txt"), None);
        assert_eq!(t("http://127.0.0.1:47613/?folder=/x:/%2e%2e"), None);
        assert_eq!(t("http://127.0.0.1:47613/?folder=/x:/%zz"), None);
        assert_eq!(t("http://127.0.0.1:47613/?folder=/x:/%ff"), None, "invalid UTF-8");
        assert_eq!(t("http://127.0.0.1:47613/?folder=//evil/share"), None);
        assert_eq!(t("http://127.0.0.1:47613/?folder=/y:/p"), None);
        assert_eq!(t("http://127.0.0.1:47613/?tkn=abc"), None);
        assert_eq!(t("http://127.0.0.1:47613/"), None);
        // a fragment is not a query
        assert_eq!(t("http://127.0.0.1:47613/#?folder=/x:/p"), None);
    }

    #[test]
    fn observing_a_url_tells_open_nothing_and_invalid_apart() {
        let root = Target { kind: Kind::Folder, rel: String::new() };
        assert_eq!(observe_url("http://127.0.0.1:1/?tkn=a&folder=/x:/", 'x'), Seen::Open(root));
        assert_eq!(observe_url("http://127.0.0.1:1/?tkn=a", 'x'), Seen::Nothing);
        assert_eq!(observe_url("http://127.0.0.1:1/", 'x'), Seen::Nothing);
        assert_eq!(observe_url("http://127.0.0.1:1/?folder=/x:/..", 'x'), Seen::Invalid);
        assert_eq!(observe_url("http://127.0.0.1:1/?workspace=/y:/a.code-workspace", 'x'), Seen::Invalid);
        assert_eq!(observe_url("http://127.0.0.1:1/?folder=%zz", 'x'), Seen::Invalid);
    }

    #[test]
    fn the_start_url_query_uses_the_current_letter_and_encodes() {
        let f = |rel: &str| url_query(&Target { kind: Kind::Folder, rel: rel.into() }, 'Z');
        assert_eq!(f(""), "folder=/z:/");
        assert_eq!(f("prj1/sub"), "folder=/z:/prj1/sub");
        assert_eq!(f("my proj&x=1"), "folder=/z:/my%20proj%26x%3D1");
        assert_eq!(url_query(&Target { kind: Kind::Workspace, rel: "a.code-workspace".into() }, 'q'), "workspace=/q:/a.code-workspace");
        // what it writes reads back
        let t = Target { kind: Kind::Folder, rel: "Müller & Söhne/#1".into() };
        let url = format!("http://127.0.0.1:1/?tkn=x&{}", url_query(&t, 'k'));
        assert_eq!(target_from_url(&url, 'K'), Some(t));
    }

    #[test]
    fn save_and_load_round_trip_for_the_same_root_only() {
        let top = scratch("rt");
        let (data, root) = (top.join("data"), top.join("ws"));
        std::fs::create_dir_all(root.join("prj1").join("sub")).unwrap();
        std::fs::write(root.join("a.code-workspace"), "{}").unwrap();
        std::fs::write(root.join("file.txt"), "x").unwrap();
        let folder = |r: &str| Target { kind: Kind::Folder, rel: r.into() };

        save(&data, &root, &folder("prj1/sub")).unwrap();
        assert_eq!(load(&data, &root), Some(folder("prj1/sub")));
        // another workspace root: ignored
        let other = top.join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert_eq!(load(&data, &other), None);
        // the folder is gone: ignored
        std::fs::remove_dir_all(root.join("prj1").join("sub")).unwrap();
        assert_eq!(load(&data, &root), None);
        // the root itself, a workspace file, a folder that is a file
        save(&data, &root, &folder("")).unwrap();
        assert_eq!(load(&data, &root), Some(folder("")));
        let ws = Target { kind: Kind::Workspace, rel: "a.code-workspace".into() };
        save(&data, &root, &ws).unwrap();
        assert_eq!(load(&data, &root), Some(ws));
        save(&data, &root, &folder("file.txt")).unwrap();
        assert_eq!(load(&data, &root), None, "a file is not a folder");
        // the root path is compared case-insensitively
        save(&data, &root, &folder("prj1")).unwrap();
        let up = PathBuf::from(root.to_string_lossy().to_ascii_uppercase());
        assert_eq!(load(&data, &up), Some(folder("prj1")));
        // an invalid path is never written
        assert!(save(&data, &root, &folder("../x")).is_err());
        assert_eq!(load(&data, &root), Some(folder("prj1")), "the old entry is kept");
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn the_same_root_restores_however_it_is_spelled_and_another_root_does_not() {
        let top = scratch("spell");
        let (data, root) = (top.join("data"), top.join("ws"));
        std::fs::create_dir_all(root.join("prj1")).unwrap();
        let folder = |r: &str| Target { kind: Kind::Folder, rel: r.into() };
        save(&data, &root, &folder("prj1")).unwrap();
        // explicit argument or last-workspace: the same root, spelled with a trailing slash or other case
        let trailing = PathBuf::from(format!("{}\\", root.display()));
        assert_eq!(load(&data, &trailing), Some(folder("prj1")));
        let up = PathBuf::from(root.to_string_lossy().to_ascii_uppercase());
        assert_eq!(load(&data, &up), Some(folder("prj1")));
        // a different root (even a parent or a child) restores nothing
        assert_eq!(load(&data, &top), None);
        std::fs::create_dir_all(root.join("prj1").join("in")).unwrap();
        assert_eq!(load(&data, &root.join("prj1")), None);
        // no data yet, and a missing folder
        assert_eq!(load(&top.join("nodata"), &root), None);
        std::fs::remove_dir_all(root.join("prj1").join("in")).unwrap();
        std::fs::remove_dir_all(root.join("prj1")).unwrap();
        assert_eq!(load(&data, &root), None, "a missing folder falls back to the root (no target)");
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn a_tampered_or_odd_file_is_ignored() {
        let top = scratch("bad");
        let (data, root) = (top.join("data"), top.join("ws"));
        std::fs::create_dir_all(root.join("p")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let good = render(&root, &Target { kind: Kind::Folder, rel: "p".into() });
        let write = |s: &str| std::fs::write(file_path(&data), s).unwrap();
        write(&good);
        assert!(load(&data, &root).is_some());
        for bad in [
            good.replace("rel=p", "rel=../p"),
            good.replace("rel=p", "rel=C:/Windows"),
            good.replace("rel=p", "rel=/p"),
            good.replace("rel=p", "rel=p\\q"),
            good.replace("kind=folder", "kind=other"),
            good.replace(FORMAT_LINE, "something else"),
            good.replace("rel=p", ""),
            String::new(),
        ] {
            write(&bad);
            assert_eq!(load(&data, &root), None, "must be ignored: {bad:?}");
        }
        std::fs::write(file_path(&data), vec![b'a'; 20_000]).unwrap();
        assert_eq!(load(&data, &root), None, "oversized");
        // no file at all
        std::fs::remove_file(file_path(&data)).unwrap();
        assert_eq!(load(&data, &root), None);
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn a_junction_that_leaves_the_root_is_not_restored() {
        let top = scratch("junction");
        let (data, root, outside) = (top.join("data"), top.join("ws"), top.join("outside"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(outside.join("secret")).unwrap();
        if !crate::safefs::test_support::junction(&root.join("link"), &outside) {
            eprintln!("SKIPPED: cannot create a junction here");
            let _ = std::fs::remove_dir_all(&top);
            return;
        }
        save(&data, &root, &Target { kind: Kind::Folder, rel: "link/secret".into() }).unwrap();
        assert_eq!(load(&data, &root), None, "the real path is outside the workspace root");
        // a junction that stays inside is fine
        std::fs::create_dir_all(root.join("real").join("deep")).unwrap();
        if crate::safefs::test_support::junction(&root.join("inner"), &root.join("real")) {
            let t = Target { kind: Kind::Folder, rel: "inner/deep".into() };
            save(&data, &root, &t).unwrap();
            assert_eq!(load(&data, &root), Some(t));
            let _ = std::fs::remove_dir(root.join("inner"));
        }
        let _ = std::fs::remove_dir(root.join("link"));
        let _ = std::fs::remove_dir_all(&top);
    }
}
