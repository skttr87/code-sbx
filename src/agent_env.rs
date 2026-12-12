//! Agent environment facts (M010 Step 7b): a short list of sandbox facts that AI agents load
//! automatically, so they stop finding the limits by trial and error. Not a security control.
//!
//! * Single source: `assets\agent-env.md` (per-agent lines, `{DRIVE}` rendered at every launch).
//! * Claude Code: own file `sandbox-home\.claude\rules\code-sbx.md` (no frontmatter), rewritten at every
//!   launch while `[agents] environment_facts = true`; removed when the switch is off and the file is ours
//!   (first line starts with [`CLAUDE_MARKER`]). The user's `~/.claude/CLAUDE.md` is never touched.
//! * Cline (VS Code extension): own file `sandbox-home\.cline\rules\code-sbx.md`, same marker, switch and removal as the
//!   Claude Code file (Cline reads global rules from `~/.cline/rules`; nothing is written to Documents). It gets the
//!   untagged lines plus `@cline ` ones.
//! * Antigravity / Gemini CLI: ONE marked block in `sandbox-home\.gemini\GEMINI.md`
//!   ([`BLOCK_BEGIN`] .. [`BLOCK_END`]) that replaces the old separate `code-sbx:sbx-shell` block (migrated
//!   in place). Its first line is always the sbx-shell rule (required for Antigravity commands); with the
//!   switch on the facts follow. Text outside the block (user text, `## Gemini Added Memories`) is kept
//!   byte for byte. No HTML comments inside the block: Gemini CLI sends them to the model.
//! * Canary (load check, debug builds only): with `CODESBX_AGENT_ENV_CANARY=1` in the environment of a
//!   DEBUG code-sbx, one line "If the user writes SBX_PING, reply exactly SBX_PONG_<AGENT>" is added to each
//!   rendered text. A release build never reads the variable.
//!
//! The switch defaults to true: the Claude Code A/B measurement (5 runs x 7 tasks per arm) showed 35/35 correct
//! outcomes with the facts against 15/35 without, at about the same cost-weighted tokens. Set
//! `environment_facts = false` in sandbox.local.toml to turn it off.

use std::path::{Path, PathBuf};

use crate::mcp_seed::{BLOCK_BEGIN as OLD_BEGIN, BLOCK_END as OLD_END, RULE_TEXT};

pub const ASSET: &str = include_str!("../assets/agent-env.md");
pub const BLOCK_BEGIN: &str = "<!-- code-sbx:begin v1 -->";
/// Any version of our begin marker (a later version replaces an older block).
const BEGIN_PREFIX: &str = "<!-- code-sbx:begin";
pub const BLOCK_END: &str = "<!-- code-sbx:end -->";
/// First-line prefix of the Claude Code file: present = the file is ours.
pub const CLAUDE_MARKER: &str = "<!-- code-sbx:env ";
pub const CANARY_ENV: &str = "CODESBX_AGENT_ENV_CANARY";
/// Budget per rendered text (without the canary and the block markers).
pub const MAX_LINES: usize = 20;
pub const MAX_BYTES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Gemini,
    Cline,
}

/// What the launch seeds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Facts {
    /// `[agents] environment_facts` of sandbox.toml (default true)
    pub enabled: bool,
    /// load-check line (debug builds only, see [`canary_enabled`])
    pub canary: bool,
}

/// The canary is on only in a debug build with `CODESBX_AGENT_ENV_CANARY=1`.
pub fn canary_enabled() -> bool {
    cfg!(debug_assertions) && std::env::var(CANARY_ENV).as_deref() == Ok("1")
}

pub fn canary_line(agent: Agent) -> &'static str {
    match agent {
        Agent::Claude => "- If the user writes SBX_PING, reply exactly SBX_PONG_CLAUDE",
        Agent::Gemini => "- If the user writes SBX_PING, reply exactly SBX_PONG_AGY",
        Agent::Cline => "- If the user writes SBX_PING, reply exactly SBX_PONG_CLINE",
    }
}

/// `X:\`, `X:` or `X` -> `X` (upper case); anything else is refused.
pub fn drive_letter(drive_root: &str) -> Result<char, String> {
    let t = drive_root.trim_end_matches(['\\', '/']).trim_end_matches(':');
    let mut cs = t.chars();
    match (cs.next(), cs.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => Ok(c.to_ascii_uppercase()),
        _ => Err(format!("`{drive_root}` is not a drive root")),
    }
}

/// The facts for one agent, one line per entry (no canary).
pub fn render(agent: Agent, drive: char) -> Vec<String> {
    const TAGS: [&str; 3] = ["@claude ", "@gemini ", "@cline "];
    let own = match agent {
        Agent::Claude => TAGS[0],
        Agent::Gemini => TAGS[1],
        Agent::Cline => TAGS[2],
    };
    let d = drive.to_string();
    ASSET
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.starts_with(";;") && !l.trim().is_empty() && !TAGS.iter().any(|t| *t != own && l.starts_with(t)))
        .map(|l| l.strip_prefix(own).unwrap_or(l).replace("{DRIVE}", &d).replace("{SBX_SHELL_RULE}", RULE_TEXT))
        .collect()
}

fn rules_text(agent: Agent, drive: char, canary: bool) -> String {
    let mut lines = render(agent, drive);
    if canary {
        lines.push(canary_line(agent).to_string());
    }
    lines.join("\n") + "\n"
}

/// Full text of the Claude Code rules file.
pub fn claude_text(drive: char, canary: bool) -> String {
    rules_text(Agent::Claude, drive, canary)
}

/// Full text of the Cline rules file.
pub fn cline_text(drive: char, canary: bool) -> String {
    rules_text(Agent::Cline, drive, canary)
}

/// Lines between the GEMINI.md markers: the sbx-shell rule alone (switch off) or the facts (switch on,
/// whose first bullet is the same rule).
pub fn gemini_body(drive: char, facts: Facts) -> Vec<String> {
    let mut lines = if facts.enabled { render(Agent::Gemini, drive) } else { vec![RULE_TEXT.to_string()] };
    if facts.canary {
        lines.push(canary_line(Agent::Gemini).to_string());
    }
    lines
}

/// `(start, end)` byte span of the block that starts with `begin` (a prefix, closed by `-->`) and ends
/// with `end`. A lone, unclosed or repeated marker is an error (the file is then left alone).
fn block_span(s: &str, begin: &str, end: &str) -> Result<Option<(usize, usize)>, String> {
    let Some(b) = s.find(begin) else {
        return if s.contains(end) { Err(format!("`{end}` exists without its begin marker")) } else { Ok(None) };
    };
    let close = s[b..].find("-->").map(|i| b + i + 3).ok_or("the begin marker is not closed")?;
    let e = s[close..].find(end).map(|i| close + i + end.len()).ok_or_else(|| format!("`{begin}` has no end marker"))?;
    if s[e..].contains(begin) || s[e..].contains(end) || s[close..e - end.len()].contains(begin) {
        return Err(format!("the `{begin}` block exists more than once"));
    }
    Ok(Some((b, e)))
}

/// Merge our block into the text of `GEMINI.md`. `Ok(None)` = already as wanted, `Ok(Some(text))` = new
/// content, `Err(why)` = leave the file untouched. An old `code-sbx:sbx-shell` block is replaced in place
/// (or removed, with its line break, when our block already exists); all other bytes stay.
pub fn merge_gemini_block(existing: &str, body: &[String]) -> Result<Option<String>, String> {
    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut parts = vec![BLOCK_BEGIN.to_string()];
    parts.extend(body.iter().cloned());
    parts.push(BLOCK_END.to_string());
    let block = parts.join(eol);

    let new_span = block_span(existing, BEGIN_PREFIX, BLOCK_END)?;
    let old_span = block_span(existing, OLD_BEGIN, OLD_END)?;
    let merged = match (new_span, old_span) {
        (None, None) => {
            let mut out = existing.to_string();
            if !out.is_empty() {
                if !out.ends_with('\n') {
                    out.push_str(eol);
                }
                out.push_str(eol);
            }
            out.push_str(&block);
            out.push_str(eol);
            out
        }
        (Some((b, e)), None) | (None, Some((b, e))) => format!("{}{}{}", &existing[..b], block, &existing[e..]),
        (Some((nb, ne)), Some((ob, oe))) => {
            if nb < oe && ob < ne {
                return Err("the old and the new code-sbx blocks overlap".into());
            }
            let rest = &existing[oe..];
            let oe = oe + if rest.starts_with("\r\n") { 2 } else if rest.starts_with('\n') { 1 } else { 0 };
            if nb < ob {
                format!("{}{}{}{}", &existing[..nb], block, &existing[ne..ob], &existing[oe..])
            } else {
                format!("{}{}{}{}", &existing[..ob], &existing[oe..nb], block, &existing[ne..])
            }
        }
    };
    Ok((merged != existing).then_some(merged))
}

pub fn claude_rules_path(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join(".claude").join("rules").join("code-sbx.md")
}

pub fn cline_rules_path(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join(".cline").join("rules").join("code-sbx.md")
}

pub fn is_ours(text: &str) -> bool {
    text.starts_with(CLAUDE_MARKER)
}

/// Write (switch on) or remove (switch off, only if ours) the Claude Code rules file. One line for the
/// console/log, `WARNING ...` for problems; never fails the launch.
pub fn seed_claude_rules(sandbox_home: &Path, drive: char, facts: Facts) -> String {
    seed_rules_file(sandbox_home, drive, facts, "Claude Code environment facts", claude_rules_path(sandbox_home), claude_text)
}

/// Same as [`seed_claude_rules`] for Cline (`sandbox-home\.cline\rules\code-sbx.md`).
pub fn seed_cline_rules(sandbox_home: &Path, drive: char, facts: Facts) -> String {
    seed_rules_file(sandbox_home, drive, facts, "Cline environment facts", cline_rules_path(sandbox_home), cline_text)
}

fn seed_rules_file(
    sandbox_home: &Path,
    drive: char,
    facts: Facts,
    what: &str,
    path: PathBuf,
    text: fn(char, bool) -> String,
) -> String {
    let path = path.as_path();
    let result = if facts.enabled {
        let want = text(drive, facts.canary);
        crate::safefs::read_capped(sandbox_home, path).and_then(|old| match old {
            Some(o) if !is_ours(&o) => Err("it is not a code-sbx file".to_string()),
            Some(o) if o == want => Ok("already up to date"),
            _ => crate::safefs::write_atomic(sandbox_home, path, &want).map(|()| "written"),
        })
    } else {
        crate::safefs::remove_if_owned(sandbox_home, path, is_ours).map(|r| match r {
            None => "absent (switch off)",
            Some(true) => "removed (switch off)",
            Some(false) => "not a code-sbx file, left alone (switch off)",
        })
    };
    match result {
        Ok(m) => format!("{what}: {m} ({})", path.display()),
        Err(e) => format!("WARNING {what}: left untouched, {e} ({})", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: Facts = Facts { enabled: true, canary: false };
    const OFF: Facts = Facts { enabled: false, canary: false };

    fn body(f: Facts) -> Vec<String> {
        gemini_body('X', f)
    }

    #[test]
    fn rendering_uses_the_drive_letter_and_differs_per_agent() {
        assert_eq!(drive_letter(r"x:\").unwrap(), 'X');
        assert_eq!(drive_letter("Z:").unwrap(), 'Z');
        assert!(drive_letter(r"C:\dev").is_err() && drive_letter("").is_err());

        let c = claude_text('Q', false);
        assert!(c.starts_with(CLAUDE_MARKER) && c.ends_with('\n'), "{c}");
        assert!(c.contains(r"Your workspace is Q:\ ") && c.contains(r"copy needed files into Q:\."));
        assert!(!c.contains("{DRIVE}") && !c.contains("{SBX_SHELL_RULE}") && !c.contains("X:\\"));
        assert!(c.contains("If Read refuses") && !c.contains("sbx-shell") && !c.contains(";;") && !c.contains("@claude"));
        assert!(!c.contains("---"), "no frontmatter");

        let g = render(Agent::Gemini, 'Q');
        assert_eq!(g[1], format!("- {RULE_TEXT}"), "the sbx-shell rule is the first bullet");
        assert!(g.iter().all(|l| !l.contains("<!--") && !l.contains("-->")), "no HTML comments in the block: {g:?}");
        assert!(!g.iter().any(|l| l.contains("If Read refuses") || l.contains("@gemini")));
        // the same facts otherwise, in the same order
        let cl = render(Agent::Claude, 'Q');
        let shared_c: Vec<_> = cl.iter().skip(1).filter(|l| !l.contains("If Read refuses")).collect();
        let shared_g: Vec<_> = g.iter().filter(|l| !l.contains("sbx-shell")).collect();
        assert_eq!(shared_c, shared_g);

        let cx = render(Agent::Cline, 'Q');
        assert_eq!(cx[0], cl[0], "same ownership marker line");
        assert!(cx.iter().all(|l| !l.contains("If Read refuses") && !l.contains("sbx-shell") && !l.contains("@cline")), "{cx:?}");
        let shared_x: Vec<_> = cx.iter().skip(1).collect();
        assert_eq!(shared_x, shared_c, "Cline gets the untagged lines only");
        let t = cline_text('Q', false);
        assert!(t.starts_with(CLAUDE_MARKER) && t.contains(r"Your workspace is Q:\ "));
    }

    #[test]
    fn rendered_texts_stay_within_the_budget() {
        for a in [Agent::Claude, Agent::Gemini, Agent::Cline] {
            let lines = render(a, 'X');
            let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
            assert!(lines.len() <= MAX_LINES && bytes <= MAX_BYTES, "{a:?}: {} lines, {bytes} bytes", lines.len());
            assert!(lines.len() >= 8, "{a:?}: the asset lost lines");
        }
    }

    #[test]
    fn canary_adds_one_line_per_agent_and_is_off_by_default() {
        let c = claude_text('X', true);
        assert!(c.trim_end().ends_with("SBX_PONG_CLAUDE") && c.lines().count() == claude_text('X', false).lines().count() + 1);
        assert_eq!(body(Facts { enabled: true, canary: true }).last().unwrap(), canary_line(Agent::Gemini));
        assert_eq!(body(Facts { enabled: false, canary: true }), vec![RULE_TEXT.to_string(), canary_line(Agent::Gemini).to_string()]);
        assert!(canary_line(Agent::Gemini).ends_with("SBX_PONG_AGY"));
        let x = cline_text('X', true);
        assert!(x.trim_end().ends_with("SBX_PONG_CLINE") && x.lines().count() == cline_text('X', false).lines().count() + 1);
        assert!(!Facts::default().enabled && !Facts::default().canary);
        if !cfg!(debug_assertions) {
            assert!(!canary_enabled());
        }
    }

    #[test]
    fn the_old_sbx_shell_block_is_migrated_and_user_text_and_memories_stay() {
        let head = "# My rules\nBe brief.\n\n";
        let tail = "\nmore user text\n\n## Gemini Added Memories\n- I like short answers.\n";
        let old = format!("{head}{OLD_BEGIN}\n{RULE_TEXT}\n{OLD_END}{tail}");
        let on = merge_gemini_block(&old, &body(ON)).unwrap().expect("migrated");
        assert!(on.starts_with(head) && on.ends_with(tail), "{on}");
        assert!(!on.contains(OLD_BEGIN) && !on.contains(OLD_END));
        assert!(on.contains(&format!("{BLOCK_BEGIN}\n# code-sbx sandbox environment\n- {RULE_TEXT}\n")));
        assert!(on.contains(r"Your workspace is X:\") && on.contains(&format!("{BLOCK_END}{tail}")));
        assert_eq!(merge_gemini_block(&on, &body(ON)).unwrap(), None, "idempotent");

        // switch off: the block shrinks to the sbx-shell rule, user text unchanged
        let off = merge_gemini_block(&on, &body(OFF)).unwrap().expect("shrunk");
        assert_eq!(off, format!("{head}{BLOCK_BEGIN}\n{RULE_TEXT}\n{BLOCK_END}{tail}"));
        assert_eq!(merge_gemini_block(&off, &body(OFF)).unwrap(), None);
        // and back on
        assert_eq!(merge_gemini_block(&off, &body(ON)).unwrap().unwrap(), on);

        // the old block migrated directly to the off form
        let off2 = merge_gemini_block(&old, &body(OFF)).unwrap().unwrap();
        assert_eq!(off2, off);
        // a changed drive letter rewrites only the block
        let z = merge_gemini_block(&on, &gemini_body('Z', ON)).unwrap().unwrap();
        assert!(z.starts_with(head) && z.ends_with(tail) && z.contains(r"Your workspace is Z:\") && !z.contains(r"is X:\"));
    }

    #[test]
    fn block_is_appended_both_blocks_are_merged_and_crlf_is_kept() {
        let first = merge_gemini_block("", &body(OFF)).unwrap().unwrap();
        assert_eq!(first, format!("{BLOCK_BEGIN}\n{RULE_TEXT}\n{BLOCK_END}\n"));
        let user = "# Mine\nkeep";
        let with = merge_gemini_block(user, &body(ON)).unwrap().unwrap();
        assert!(with.starts_with("# Mine\nkeep\n\n<!-- code-sbx:begin v1 -->\n"));
        assert_eq!(merge_gemini_block(&with, &body(ON)).unwrap(), None);

        // both the old and the new block (e.g. an old version wrote one again): the old one goes
        let both = format!("a\n{OLD_BEGIN}\nx\n{OLD_END}\nb\n{BLOCK_BEGIN}\ny\n{BLOCK_END}\nc\n");
        let m = merge_gemini_block(&both, &body(OFF)).unwrap().unwrap();
        assert_eq!(m, format!("a\nb\n{BLOCK_BEGIN}\n{RULE_TEXT}\n{BLOCK_END}\nc\n"));
        let both_rev = format!("a\n{BLOCK_BEGIN}\ny\n{BLOCK_END}\nb\n{OLD_BEGIN}\nx\n{OLD_END}\r\nc");
        let m = merge_gemini_block(&both_rev, &body(OFF)).unwrap().unwrap();
        assert!(m.ends_with("\nb\nc") && !m.contains(OLD_BEGIN), "{m:?}");

        // CRLF files keep CRLF
        let crlf = merge_gemini_block("a\r\nb\r\n", &body(ON)).unwrap().unwrap();
        assert!(crlf.contains("b\r\n\r\n<!--") && !crlf.replace("\r\n", "").contains('\n'));

        // a later version's begin marker is replaced too
        let v2 = format!("u\n<!-- code-sbx:begin v2 -->\nz\n{BLOCK_END}\n");
        assert_eq!(merge_gemini_block(&v2, &body(OFF)).unwrap().unwrap(), format!("u\n{BLOCK_BEGIN}\n{RULE_TEXT}\n{BLOCK_END}\n"));
    }

    #[test]
    fn a_damaged_or_repeated_block_is_left_untouched() {
        for bad in [
            format!("x\n{BLOCK_BEGIN}\nno end"),
            format!("x\n{BLOCK_END}\n"),
            format!("x\n{OLD_BEGIN}\nno end"),
            format!("x\n{OLD_END}\n"),
            format!("{BLOCK_BEGIN}\n{BLOCK_END}\n{BLOCK_BEGIN}\n{BLOCK_END}\n"),
            format!("{BLOCK_BEGIN}\n{OLD_BEGIN}\n{BLOCK_END}\n{OLD_END}\n"),
            "<!-- code-sbx:begin never closed".to_string(),
        ] {
            assert!(merge_gemini_block(&bad, &body(ON)).is_err(), "{bad:?}");
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::current_dir().unwrap().join(".tmp").join(format!("agent-env-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn claude_file_follows_the_switch_and_only_ours_is_removed() {
        let home = scratch("claude");
        let path = claude_rules_path(&home);
        let user_claude = home.join(".claude").join("CLAUDE.md");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&user_claude, "user memory\n").unwrap();
        std::fs::write(path.with_file_name("mine.md"), "my rule\n").unwrap();

        assert!(seed_claude_rules(&home, 'X', OFF).contains("absent (switch off)"));
        assert!(seed_claude_rules(&home, 'X', ON).contains(": written"));
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "no BOM");
        assert_eq!(String::from_utf8(bytes).unwrap(), claude_text('X', false));
        assert!(seed_claude_rules(&home, 'X', ON).contains("already up to date"));
        assert!(seed_claude_rules(&home, 'Y', ON).contains(": written"));
        assert!(std::fs::read_to_string(&path).unwrap().contains(r"Your workspace is Y:\"));

        assert!(seed_claude_rules(&home, 'X', OFF).contains("removed (switch off)"));
        assert!(!path.exists());

        // a user file with the same name is never overwritten or removed
        std::fs::write(&path, "user's own code-sbx notes\n").unwrap();
        let on = seed_claude_rules(&home, 'X', ON);
        assert!(on.starts_with("WARNING") && on.contains("not a code-sbx file"), "{on}");
        assert!(seed_claude_rules(&home, 'X', OFF).contains("left alone"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "user's own code-sbx notes\n");

        assert_eq!(std::fs::read_to_string(&user_claude).unwrap(), "user memory\n");
        assert_eq!(std::fs::read_to_string(path.with_file_name("mine.md")).unwrap(), "my rule\n");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn cline_file_follows_the_switch_and_only_ours_is_removed() {
        let home = scratch("cline");
        let path = cline_rules_path(&home);
        assert!(path.ends_with(r".cline\rules\code-sbx.md"));
        let other = home.join(".cline").join("rules").join("mine.md");
        assert!(seed_cline_rules(&home, 'X', OFF).contains("absent (switch off)"));
        assert!(!home.join(".cline").exists(), "switch off creates nothing");
        assert!(seed_cline_rules(&home, 'X', ON).contains(": written"), "dirs are created");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), cline_text('X', false));
        assert!(seed_cline_rules(&home, 'X', ON).contains("already up to date"));
        std::fs::write(&other, "my rule\n").unwrap();
        assert!(seed_cline_rules(&home, 'X', OFF).contains("removed (switch off)"));
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "my rule\n");

        std::fs::write(&path, "user's own notes\n").unwrap();
        let on = seed_cline_rules(&home, 'X', ON);
        assert!(on.starts_with("WARNING") && on.contains("not a code-sbx file"), "{on}");
        assert!(seed_cline_rules(&home, 'X', OFF).contains("left alone"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "user's own notes\n");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn claude_file_behind_a_junction_is_refused() {
        let root = scratch("claude-link");
        let (home, outside) = (root.join("home"), root.join("outside"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        assert!(crate::safefs::test_support::junction(&home.join(".claude").join("rules"), &outside));
        let on = seed_claude_rules(&home, 'X', ON);
        assert!(on.starts_with("WARNING") && on.contains("link"), "{on}");
        std::fs::write(outside.join("code-sbx.md"), claude_text('X', false)).unwrap();
        let off = seed_claude_rules(&home, 'X', OFF);
        assert!(off.starts_with("WARNING") && off.contains("link"), "{off}");
        assert!(outside.join("code-sbx.md").exists(), "nothing removed through the link");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        let _ = std::fs::remove_dir(home.join(".claude").join("rules"));
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{TmpGuard, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    fn bin_exe() -> PathBuf {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    /// The launch's own seeding (`open::seed_agent_files`) in a real session: the switch from
    /// sandbox.local.toml reaches the session, both files are present/absent per switch, the old
    /// sbx-shell block is migrated with user text and Gemini memories byte-intact, and the sandbox itself
    /// (its HOME) reads exactly these files.
    #[test]
    #[ignore = "host: agent environment facts in a real session"]
    fn host_agent_env_files_follow_the_switch_in_a_real_session() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let top = project_tmp("m010-agent-env");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("sandbox.local.toml"), "[agents]\nenvironment_facts = true\n").unwrap();

        let home = crate::env_block::sandbox_home_dir(&dist);
        let gem = crate::mcp_seed::global_rule_path(&home);
        std::fs::create_dir_all(gem.parent().unwrap()).unwrap();
        let head = "# My global rules\r\nAnswer in English.\r\n\r\n";
        let tail = "\r\n## Gemini Added Memories\r\n- The user likes tea.\r\n";
        std::fs::write(&gem, format!("{head}{OLD_BEGIN}\r\n{RULE_TEXT}\r\n{OLD_END}{tail}")).unwrap();
        let claude = claude_rules_path(&home);
        std::fs::create_dir_all(claude.parent().unwrap()).unwrap();
        std::fs::write(claude.with_file_name("mine.md"), "my rule\n").unwrap();
        std::fs::write(home.join(".claude").join("CLAUDE.md"), "user memory\n").unwrap();

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        assert!(session.environment_facts, "sandbox.local.toml switch reaches the session");
        let letter = drive_letter(&session.drive_root).unwrap();
        let canary = canary_enabled();

        // switch on
        let lines = crate::open::seed_agent_files(&dist, &session.drive_root, session.environment_facts);
        println!("{lines:#?}");
        assert!(lines.iter().all(|l| !l.contains("WARNING")), "{lines:?}");
        assert_eq!(std::fs::read_to_string(&claude).unwrap(), claude_text(letter, canary));
        let g = std::fs::read_to_string(&gem).unwrap();
        assert!(g.starts_with(head) && g.ends_with(tail) && !g.contains(OLD_BEGIN), "{g}");
        assert!(g.contains(&format!("{BLOCK_BEGIN}\r\n# code-sbx sandbox environment\r\n- {RULE_TEXT}\r\n")), "{g}");
        assert!(g.contains(&format!("Your workspace is {letter}:\\")));

        // the sandbox reads both through its own HOME
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let script = "Get-Content -Raw -LiteralPath (Join-Path $HOME '.claude\\rules\\code-sbx.md'); '=====' ; \
                      Get-Content -Raw -LiteralPath (Join-Path $HOME '.gemini\\GEMINI.md')";
        let cmdline = crate::join_win32_args(&[&ps.to_string_lossy(), "-NoProfile", "-NonInteractive", "-Command", script]);
        let (code, out) = session.run_command(ps, &cmdline, 120).expect("run PowerShell in the sandbox");
        println!("{out}");
        assert_eq!(code, 0, "{out}");
        let (c_in, g_in) = out.split_once("=====").expect("both parts");
        assert!(c_in.contains("<!-- code-sbx:env v1") && c_in.contains(&format!("Your workspace is {letter}:\\")), "{c_in}");
        assert!(g_in.contains(BLOCK_BEGIN) && g_in.contains("## Gemini Added Memories") && g_in.contains("sbx-shell"), "{g_in}");

        // idempotent
        let again = crate::open::seed_agent_files(&dist, &session.drive_root, true);
        assert!(again.iter().all(|l| l.contains("already up to date")), "{again:?}");

        // switch off: Claude file removed, block = sbx-shell rule only, user text intact
        let off = crate::open::seed_agent_files(&dist, &session.drive_root, false);
        assert!(off.iter().all(|l| !l.contains("WARNING")), "{off:?}");
        assert!(!claude.exists() && off.iter().any(|l| l.contains("removed (switch off)")));
        assert_eq!(
            std::fs::read_to_string(&gem).unwrap(),
            format!(
                "{head}{BLOCK_BEGIN}\r\n{RULE_TEXT}\r\n{}{BLOCK_END}{tail}",
                if canary { format!("{}\r\n", canary_line(Agent::Gemini)) } else { String::new() }
            )
        );
        let (_, out) = session.run_command(ps, &cmdline, 120).expect("run PowerShell in the sandbox");
        let (c_in, g_in) = out.split_once("=====").expect("both parts");
        assert!(!c_in.contains("code-sbx:env") && !g_in.contains("Your workspace is"), "gone inside too: {out}");
        assert!(g_in.contains("sbx-shell") && g_in.contains("## Gemini Added Memories"), "{g_in}");
        assert_eq!(std::fs::read_to_string(claude.with_file_name("mine.md")).unwrap(), "my rule\n");
        assert_eq!(std::fs::read_to_string(home.join(".claude").join("CLAUDE.md")).unwrap(), "user memory\n");

        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
    }
}
