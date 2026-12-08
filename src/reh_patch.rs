//! H11 reh-web patches: exact literal replacement in named files only, SHA-256 checked before
//! (pinned original) and after (pinned patched); any mismatch restores the original bytes and
//! fails closed. Pins are per VSCodium version (1.143.17232; S12 Q2, S13a).
//!
//! H14 (M009): the webview URL template in `workbench.js` is NOT patched any more (upstream
//! `https://{{uuid}}.vscode-cdn.net/...` stays). The `server-main.js` CSP `frame-src` literal is
//! also kept OUT for now; Steps 2/4 confirm whether it is needed with the vscode-cdn route.
//! `useConptyDll` is a workbench setting (`terminal.integrated.windowsUseConptyDll`), not a JS patch.

use std::fs;
use std::path::{Path, PathBuf};

use crate::download::sha256_file;

/// One exact-literal edit: `old` must occur exactly `count` times in the original file.
#[derive(Debug, Clone, Copy)]
pub struct Edit<'a> {
    pub old: &'a [u8],
    pub new: &'a [u8],
    pub count: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct PatchSpec<'a> {
    /// Path relative to the reh root, forward slashes.
    pub rel: &'a str,
    pub original_sha256: &'a str,
    pub patched_sha256: &'a str,
    pub edits: &'a [Edit<'a>],
}

// `\\.\pipe\vscode-` as written in the JS source (each backslash doubled).
const PIPE_OLD: &[u8] = br"\\\\.\\pipe\\vscode-";
const PIPE_NEW: &[u8] = br"\\\\.\\pipe\\LOCAL\\vscode-";
// Remove NODE_OPTIONS from the env-strip list so children keep `--preserve-symlinks`.
const NODE_OPTIONS_OLD: &[u8] = br#""NODE_OPTIONS","#;
const NODE_OPTIONS_NEW: &[u8] = b"";
// node-pty conpty pipe base name gets the `LOCAL\` prefix (JS source `"LOCAL\\conpty-"`).
const PTY_OLD: &[u8] = br#"return "conpty-".concat("#;
const PTY_NEW: &[u8] = br#"return "LOCAL\\conpty-".concat("#;

const EDITS_SERVER_MAIN: &[Edit<'static>] = &[
    Edit { old: PIPE_OLD, new: PIPE_NEW, count: 1 },
    Edit { old: NODE_OPTIONS_OLD, new: NODE_OPTIONS_NEW, count: 1 },
];
const EDITS_AGENT_HOST: &[Edit<'static>] = &[
    Edit { old: PIPE_OLD, new: PIPE_NEW, count: 2 },
    Edit { old: NODE_OPTIONS_OLD, new: NODE_OPTIONS_NEW, count: 1 },
];
const EDITS_PTY: &[Edit<'static>] = &[Edit { old: PTY_OLD, new: PTY_NEW, count: 1 }];

pub const REH_PATCHES: &[PatchSpec<'static>] = &[
    PatchSpec {
        rel: "out/server-main.js",
        original_sha256: "095c4040957c68c877dbf12c3708253cdbfbed05f2b8cad374dc746dd2a91f68",
        patched_sha256: "202d2c6252a63b83c391b4d1f3790e4c48290a770467c4cfec900a5856c37f00",
        edits: EDITS_SERVER_MAIN,
    },
    PatchSpec {
        rel: "out/vs/workbench/api/node/extensionHostProcess.js",
        original_sha256: "133837dc9bb5ce2d47c7b6d11c025c01761e8f808c21245282d4bf7a52abb6a5",
        patched_sha256: "a5b604364356af2d23af159882edad530a512952dc58e0cdbb7f08004a71cae0",
        edits: EDITS_SERVER_MAIN,
    },
    PatchSpec {
        rel: "out/vs/platform/agentHost/node/agentHostMain.js",
        original_sha256: "683978064a2d5cb26335481ab10b9ace8781c043c5c2ccf8533115c1225a9f8c",
        patched_sha256: "a645d825eb90e8cf0a46559d5da18b7b70515833663aed87c5d6c03b2b479b4b",
        edits: EDITS_AGENT_HOST,
    },
    PatchSpec {
        rel: "node_modules/node-pty/lib/windowsPtyAgent.js",
        original_sha256: "20eebefd1bcd3f5203e36538902ef4a8fb1fb75c810478c7e74e442b7a48f916",
        patched_sha256: "b10f3f3b48ee49d87943e6ae86fde6434a4b71dea016110838abd331505773d4",
        edits: EDITS_PTY,
    },
];

/// The three webview `pre\` files (unmodified upstream bytes) with their pinned SHA-256 for Step 4.
pub const WEBVIEW_PRE_DIR: &str = "out/vs/workbench/contrib/webview/browser/pre";
pub const WEBVIEW_PRE_FILES: &[(&str, &str)] = &[
    (
        "index.html",
        "e8f4fba4a170dc8c9a459b474fd422a12a525de904593e84c1f86f31302bb021",
    ),
    (
        "fake.html",
        "db131aba4064f00fc3aacec84e37643d89d1e5a91063bdd92431bfd20b914178",
    ),
    (
        "service-worker.js",
        "228b70cc0a756c188dc587b4fb1aec1b6db5e773d1451ef8e8123edcc007b9a3",
    ),
];

fn count_occurrences(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            n += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    n
}

fn replace_all(hay: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if i + old.len() <= hay.len() && &hay[i..i + old.len()] == old {
            out.extend_from_slice(new);
            i += old.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn sha_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn spec_path(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.replace('/', "\\"))
}

/// Patch one file. On success returns the original bytes (for rollback by the caller).
/// A file already equal to the patched pin is accepted untouched (idempotent re-run) and
/// returns `Ok(None)`.
fn apply_spec(root: &Path, spec: &PatchSpec) -> Result<Option<Vec<u8>>, String> {
    let path = spec_path(root, spec.rel);
    let before = sha256_file(&path)?;
    if sha_eq(&before, spec.patched_sha256) {
        return Ok(None);
    }
    if !sha_eq(&before, spec.original_sha256) {
        return Err(format!(
            "reh patch refused: `{}` SHA-256 `{before}` is not the pinned original `{}`",
            spec.rel, spec.original_sha256
        ));
    }
    let orig = fs::read(&path).map_err(|e| format!("read(`{}`) failed: {e}", path.display()))?;

    let mut data = orig.clone();
    for e in spec.edits {
        let n = count_occurrences(&data, e.old);
        if n != e.count {
            return Err(format!(
                "reh patch refused: `{}` has {n} occurrence(s) of a literal, expected {}",
                spec.rel, e.count
            ));
        }
        data = replace_all(&data, e.old, e.new);
    }

    let restore = |why: String| -> String {
        match fs::write(&path, &orig) {
            Ok(()) => why,
            Err(e) => format!("{why}; ALSO restoring `{}` failed: {e}", path.display()),
        }
    };
    if let Err(e) = fs::write(&path, &data) {
        return Err(restore(format!("write(`{}`) failed: {e}", path.display())));
    }
    match sha256_file(&path) {
        Ok(after) if sha_eq(&after, spec.patched_sha256) => Ok(Some(orig)),
        Ok(after) => Err(restore(format!(
            "reh patch failed: `{}` SHA-256 after patching `{after}` != pinned `{}`; original restored",
            spec.rel, spec.patched_sha256
        ))),
        Err(e) => Err(restore(e)),
    }
}

/// Apply `specs` under `root`; if any file fails, every file already patched is restored.
pub fn apply_specs(root: &Path, specs: &[PatchSpec]) -> Result<(), String> {
    let mut done: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for spec in specs {
        match apply_spec(root, spec) {
            Ok(Some(orig)) => done.push((spec_path(root, spec.rel), orig)),
            Ok(None) => {}
            Err(e) => {
                let mut msg = e;
                for (p, orig) in done.iter().rev() {
                    if let Err(re) = fs::write(p, orig) {
                        msg.push_str(&format!("; rollback of `{}` failed: {re}", p.display()));
                    }
                }
                return Err(msg);
            }
        }
    }
    Ok(())
}

/// Apply the pinned H11 patches to an extracted reh tree.
pub fn apply_reh_patches(reh_root: &Path) -> Result<(), String> {
    apply_specs(reh_root, REH_PATCHES)
}

/// Verify the three webview `pre\` files against their pins (they are never patched).
pub fn verify_webview_pre_files(reh_root: &Path) -> Result<(), String> {
    let dir = spec_path(reh_root, WEBVIEW_PRE_DIR);
    for (name, sha) in WEBVIEW_PRE_FILES {
        crate::download::verify_sha256(&dir.join(name), sha)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::download::{extract_archive, verify_sha256};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(tag: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::current_dir().unwrap().join(".tmp").join(format!("rehpatch-{tag}-{n}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn sha(path: &Path) -> String {
        sha256_file(path).unwrap()
    }

    // Synthetic input with the same literals as the real files.
    const SYN_ORIG: &[u8] = br#"a=`\\\\.\\pipe\\vscode-ipc-${r}-sock`;b=new Set(["DEBUG","NODE_OPTIONS","VSCODE_NODE_OPTIONS"]);"#;
    const SYN_PATCHED: &[u8] = br#"a=`\\\\.\\pipe\\LOCAL\\vscode-ipc-${r}-sock`;b=new Set(["DEBUG","VSCODE_NODE_OPTIONS"]);"#;
    const SYN_EDITS: &[Edit<'static>] = &[
        Edit { old: PIPE_OLD, new: PIPE_NEW, count: 1 },
        Edit { old: NODE_OPTIONS_OLD, new: NODE_OPTIONS_NEW, count: 1 },
    ];

    fn syn_pins(dir: &Path) -> (String, String) {
        let a = dir.join("o.bin");
        let b = dir.join("p.bin");
        fs::write(&a, SYN_ORIG).unwrap();
        fs::write(&b, SYN_PATCHED).unwrap();
        (sha(&a), sha(&b))
    }

    fn write_syn(root: &Path, rel: &str) {
        let p = spec_path(root, rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, SYN_ORIG).unwrap();
    }

    #[test]
    fn synthetic_literals_once_after_absent_before() {
        let d = tmp("syn");
        let (o, p) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        let spec = PatchSpec { rel: "out/a.js", original_sha256: &o, patched_sha256: &p, edits: SYN_EDITS };
        let f = root.join("out").join("a.js");
        let before = fs::read(&f).unwrap();
        assert_eq!(count_occurrences(&before, PIPE_OLD), 1);
        assert_eq!(count_occurrences(&before, PIPE_NEW), 0);
        assert_eq!(count_occurrences(&before, NODE_OPTIONS_OLD), 1);
        apply_specs(&root, &[spec]).unwrap();
        let after = fs::read(&f).unwrap();
        assert_eq!(after, SYN_PATCHED);
        assert_eq!(count_occurrences(&after, PIPE_NEW), 1);
        assert_eq!(count_occurrences(&after, NODE_OPTIONS_OLD), 0);
        // idempotent
        apply_specs(&root, &[spec]).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn pin_mismatch_refuses_and_leaves_file() {
        let d = tmp("pin");
        let (_, p) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        let wrong = "0".repeat(64);
        let spec = PatchSpec { rel: "out/a.js", original_sha256: &wrong, patched_sha256: &p, edits: SYN_EDITS };
        let err = apply_specs(&root, &[spec]).unwrap_err();
        assert!(err.contains("not the pinned original"), "{err}");
        assert_eq!(fs::read(root.join("out").join("a.js")).unwrap(), SYN_ORIG);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn wrong_patched_hash_restores_original_and_fails() {
        let d = tmp("after");
        let (o, _) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        let wrong = "1".repeat(64);
        let spec = PatchSpec { rel: "out/a.js", original_sha256: &o, patched_sha256: &wrong, edits: SYN_EDITS };
        let err = apply_specs(&root, &[spec]).unwrap_err();
        assert!(err.contains("original restored"), "{err}");
        assert_eq!(fs::read(root.join("out").join("a.js")).unwrap(), SYN_ORIG);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn literal_count_mismatch_refuses() {
        let d = tmp("cnt");
        let (o, p) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        let edits: &[Edit<'static>] = &[Edit { old: PIPE_OLD, new: PIPE_NEW, count: 2 }];
        let spec = PatchSpec { rel: "out/a.js", original_sha256: &o, patched_sha256: &p, edits };
        assert!(apply_specs(&root, &[spec]).unwrap_err().contains("expected 2"));
        assert_eq!(fs::read(root.join("out").join("a.js")).unwrap(), SYN_ORIG);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn failure_in_second_file_rolls_back_first() {
        let d = tmp("roll");
        let (o, p) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        write_syn(&root, "out/b.js");
        let wrong = "2".repeat(64);
        let s1 = PatchSpec { rel: "out/a.js", original_sha256: &o, patched_sha256: &p, edits: SYN_EDITS };
        let s2 = PatchSpec { rel: "out/b.js", original_sha256: &o, patched_sha256: &wrong, edits: SYN_EDITS };
        assert!(apply_specs(&root, &[s1, s2]).is_err());
        assert_eq!(fs::read(root.join("out").join("a.js")).unwrap(), SYN_ORIG);
        assert_eq!(fs::read(root.join("out").join("b.js")).unwrap(), SYN_ORIG);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn upstream_webview_template_is_not_patched() {
        // No H11 spec touches workbench.js and none introduces a webview URL literal.
        for s in REH_PATCHES {
            assert!(!s.rel.contains("workbench.js") && !s.rel.contains("workbench/browser"), "{}", s.rel);
            for e in s.edits {
                let n = String::from_utf8_lossy(e.new);
                assert!(!n.contains("localhost") && !n.contains("vscode-cdn") && !n.contains("frame-src"));
            }
        }
        // A tree with an unrelated workbench.js stays byte-identical after patching.
        let d = tmp("wb");
        let (o, p) = syn_pins(&d);
        let root = d.join("root");
        write_syn(&root, "out/a.js");
        let wb = spec_path(&root, "out/vs/code/browser/workbench/workbench.js");
        fs::create_dir_all(wb.parent().unwrap()).unwrap();
        let tpl = br#"webviewContentExternalEndpoint:"https://{{uuid}}.vscode-cdn.net/insider/x/out/vs/workbench/contrib/webview/browser/pre/""#;
        fs::write(&wb, tpl).unwrap();
        let spec = PatchSpec { rel: "out/a.js", original_sha256: &o, patched_sha256: &p, edits: SYN_EDITS };
        apply_specs(&root, &[spec]).unwrap();
        assert_eq!(fs::read(&wb).unwrap(), tpl);
        let _ = fs::remove_dir_all(&d);
    }

    /// Real bytes: extract the pinned reh archive (kept by S10 under `.tmp\s10\download`) and run
    /// the real H11 patch set; also checks the three `pre\` pins and that workbench.js is untouched.
    /// Skipped (with a note) when the local archive is not present.
    #[test]
    fn real_reh_archive_patches_to_pinned_hashes() {
        let cwd = std::env::current_dir().unwrap();
        let archive = cwd.join(".tmp").join("s10").join("download").join(crate::download::REH_ASSET.filename);
        if !archive.is_file() {
            eprintln!("SKIP real_reh_archive_patches_to_pinned_hashes: {} not present", archive.display());
            return;
        }
        verify_sha256(&archive, crate::download::REH_ASSET.sha256).unwrap();
        let d = tmp("real");
        let root = d.join("reh");
        extract_archive(&archive, &root).unwrap();

        let wb = spec_path(&root, "out/vs/code/browser/workbench/workbench.js");
        let wb_before = sha(&wb);
        verify_webview_pre_files(&root).unwrap();

        for s in REH_PATCHES {
            let bytes = fs::read(spec_path(&root, s.rel)).unwrap();
            for e in s.edits {
                assert_eq!(count_occurrences(&bytes, e.old), e.count, "{} before", s.rel);
                assert_eq!(count_occurrences(&bytes, e.new), 0, "{} new literal before", s.rel);
            }
        }
        apply_reh_patches(&root).unwrap();
        for s in REH_PATCHES {
            let bytes = fs::read(spec_path(&root, s.rel)).unwrap();
            assert!(sha_eq(&sha(&spec_path(&root, s.rel)), s.patched_sha256));
            for e in s.edits {
                assert_eq!(count_occurrences(&bytes, e.old), 0, "{} after", s.rel);
                if !e.new.is_empty() {
                    assert_eq!(count_occurrences(&bytes, e.new), e.count, "{} new after", s.rel);
                }
            }
        }
        assert_eq!(sha(&wb), wb_before, "workbench.js must stay upstream");
        verify_webview_pre_files(&root).unwrap();

        // Wrong original (patched file with a flipped byte) is refused, file untouched.
        let sm = spec_path(&root, "out/server-main.js");
        let mut b = fs::read(&sm).unwrap();
        b.push(b' ');
        fs::write(&sm, &b).unwrap();
        let err = apply_reh_patches(&root).unwrap_err();
        assert!(err.contains("not the pinned original"), "{err}");
        assert_eq!(fs::read(&sm).unwrap(), b);
        let _ = fs::remove_dir_all(&d);
    }
}
