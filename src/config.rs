use std::fs;
use std::path::Path;

pub const DEFAULT_SANDBOX_TOML: &str = include_str!("../assets/sandbox.toml");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityConfig {
    pub git_name: String,
    pub git_email: String,
    pub github_user: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub tier2_network: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentsConfig {
    pub hide_ai_traces: bool,
    pub boundary_mode: String,
    pub confirm_multi_file_edits: bool,
    /// Seed the agent environment facts (Claude Code rules file + combined GEMINI.md block). Default
    /// false until the A/B measurement passes (M010 Step 7b ship gate).
    pub environment_facts: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatConfig {
    /// `[compat] cmd_shim`: the sandbox PATH starts with `tools\cmdshim` and `COMSPEC` points at its `cmd.exe`
    /// (M010 Step 8). Default true; false = PATH/COMSPEC as before.
    pub cmd_shim: bool,
}

/// A memory value of `[limits]`: off, absolute MB, or a percentage of the physical memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryValue {
    Off,
    Mb(u64),
    Percent(u32),
}

impl MemoryValue {
    /// `"50%"`, `"4096"`, `"4096 MB"`, `4096` (MB) or `0` / `"0"` (off). `None` = invalid.
    fn parse(v: &TomlValue) -> Option<MemoryValue> {
        let mb = |n: u64| if n == 0 { MemoryValue::Off } else { MemoryValue::Mb(n) };
        match v {
            TomlValue::Int(n) => u64::try_from(*n).ok().filter(|n| *n <= 1 << 30).map(mb),
            TomlValue::Str(s) => {
                let t = s.trim();
                if let Some(p) = t.strip_suffix('%') {
                    let p: u32 = p.trim().parse().ok()?;
                    return match p {
                        0 => Some(MemoryValue::Off),
                        1..=100 => Some(MemoryValue::Percent(p)),
                        _ => None,
                    };
                }
                let n = t.strip_suffix("MB").or_else(|| t.strip_suffix("mb")).unwrap_or(t).trim();
                n.parse::<u64>().ok().filter(|n| *n <= 1 << 30).map(mb)
            }
            _ => None,
        }
    }

    fn to_toml(self) -> String {
        match self {
            MemoryValue::Off => "0".to_string(),
            MemoryValue::Mb(n) => n.to_string(),
            MemoryValue::Percent(p) => format!("\"{p}%\""),
        }
    }

    /// Bytes for a machine with `physical` bytes of memory, never below `floor` (0 = off).
    pub fn bytes(self, physical: u64, floor: u64) -> u64 {
        match self {
            MemoryValue::Off => 0,
            MemoryValue::Mb(n) => (n << 20).max(floor),
            MemoryValue::Percent(p) => (physical.saturating_mul(u64::from(p)) / 100).max(floor),
        }
    }
}

/// Lowest soft memory warning level: 2.5 GB.
pub const MEMORY_WARN_FLOOR: u64 = 2560 << 20;
/// Lowest hard memory limit: 4 GB (the IDE stack alone is about 1.3 GB).
pub const MEMORY_MAX_FLOOR: u64 = 4096 << 20;

/// `[limits]` (M011 Step 2b; defaults decided by Ihsan 2026-12-10: 50 % / 75 %).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitsConfig {
    pub memory_warn: MemoryValue,
    pub memory_max: MemoryValue,
    pub processes_warn: u32,
    pub processes_max: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            memory_warn: MemoryValue::Percent(50),
            memory_max: MemoryValue::Percent(75),
            processes_warn: 150,
            processes_max: 500,
        }
    }
}

impl LimitsConfig {
    /// The job limits for a machine with `physical` bytes of memory (floors 2.5 GB / 4 GB).
    pub fn resolve(&self, physical: u64) -> crate::job::JobLimits {
        crate::job::JobLimits {
            memory_warn: self.memory_warn.bytes(physical, MEMORY_WARN_FLOOR),
            memory_max: self.memory_max.bytes(physical, MEMORY_MAX_FLOOR),
            processes_warn: self.processes_warn,
            processes_max: self.processes_max,
        }
    }
}

/// Keys that older versions wrote but nothing uses any more (audit L7): a warning, never an error.
const REMOVED_KEYS: &[(&str, &str)] = &[
    ("branding", "*"),
    ("editor", "*"),
    ("extensions", "*"),
    ("env", "*"),
    ("agents", "cleanup_on_exit"),
    ("compat", "tier2_shell"),
];

const KNOWN_KEYS: &[(&str, &str)] = &[
    ("identity", "git_name"),
    ("identity", "git_email"),
    ("identity", "github_user"),
    ("network", "tier2_network"),
    ("agents", "hide_ai_traces"),
    ("agents", "boundary_mode"),
    ("agents", "confirm_multi_file_edits"),
    ("agents", "environment_facts"),
    ("compat", "cmd_shim"),
    ("workspace", "drive_letter"),
    ("window", "title_bar"),
    ("watcher", "end_repeat_offenders"),
    ("limits", "memory_warn"),
    ("limits", "memory_max"),
    ("limits", "processes_warn"),
    ("limits", "processes_max"),
];

/// `true` the first time this process sees `msg`.
fn first_time(msg: &str) -> bool {
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let mut g = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if g.iter().any(|m| m == msg) || g.len() >= 256 {
        return false;
    }
    g.push(msg.to_string());
    true
}

/// Lowest hard process limit (the IDE stack alone runs about 20-40 processes).
pub const PROCESSES_MAX_FLOOR: u32 = 64;

/// The warning for a key that is not (or no longer) used; `None` for a known key.
pub fn unknown_key_warning(section: &str, key: &str, line_no: usize) -> Option<String> {
    if KNOWN_KEYS.iter().any(|(s, k)| *s == section && *k == key) {
        return None;
    }
    let name = if section.is_empty() { key.to_string() } else { format!("[{section}] {key}") };
    if REMOVED_KEYS.iter().any(|(s, k)| *s == section && (*k == "*" || *k == key)) {
        return Some(format!("sandbox.toml line {line_no}: {name} is no longer used; it is ignored (you can delete it)"));
    }
    Some(format!("sandbox.toml line {line_no}: unknown setting {name}; it is ignored (check the spelling)"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    pub identity: IdentityConfig,
    pub network: NetworkConfig,
    pub agents: AgentsConfig,
    pub compat: CompatConfig,
    /// `[limits]`: memory and process limits of the sandbox job.
    pub limits: LimitsConfig,
    /// Preferred workspace drive letter (single A-Z letter, no colon).
    pub drive_letter: String,
    /// `[window] title_bar`: how the window's title bar gets its colours (default: follow the VS Code theme).
    pub title_bar: crate::theme::TitleBarMode,
    /// `[watcher] end_repeat_offenders`: end a sandbox program whose second system box comes within 60 s
    /// (default true; false = warn only).
    pub end_repeat_offenders: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            identity: IdentityConfig {
                git_name: String::new(),
                git_email: String::new(),
                github_user: String::new(),
            },
            network: NetworkConfig {
                tier2_network: "internet_only".to_string(),
            },
            agents: AgentsConfig {
                hide_ai_traces: true,
                boundary_mode: "block".to_string(),
                confirm_multi_file_edits: false,
                environment_facts: false,
            },
            compat: CompatConfig { cmd_shim: true },
            limits: LimitsConfig::default(),
            drive_letter: "X".to_string(),
            title_bar: crate::theme::TitleBarMode::Auto,
            end_repeat_offenders: true,
        }
    }
}

impl SandboxConfig {
    pub fn parse_toml(input: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        cfg.merge_from(input)?;
        Ok(cfg)
    }

    /// Merge keys from `override_toml` on top of `self` (used for `sandbox.local.toml`).
    pub fn merge_from(&mut self, override_toml: &str) -> Result<(), String> {
        let mut section = String::new();
        let entries = tokenize_toml(override_toml)?;
        for (line_no, item) in entries {
            match item {
                TomlItem::Section(name) => section = name,
                TomlItem::KeyValue(key, val) => {
                    self.apply_key(&section, &key, val, line_no)?;
                }
            }
        }
        Ok(())
    }

    pub fn load_with_local_override(
        base_path: &Path,
        local_path: Option<&Path>,
    ) -> Result<Self, String> {
        let base_text = fs::read_to_string(base_path)
            .map_err(|e| format!("failed to read {}: {e}", base_path.display()))?;
        let mut cfg = Self::parse_toml(&base_text)?;
        if let Some(lp) = local_path {
            if lp.exists() {
                let local_text = fs::read_to_string(lp)
                    .map_err(|e| format!("failed to read {}: {e}", lp.display()))?;
                cfg.merge_from(&local_text)?;
            }
        }
        Ok(cfg)
    }

    pub fn ensure_default_config(target_path: &Path) -> std::io::Result<()> {
        if !target_path.exists() {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target_path, DEFAULT_SANDBOX_TOML)?;
        }
        Ok(())
    }

    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("[identity]\n");
        push_kv_str(&mut out, "git_name", &self.identity.git_name);
        push_kv_str(&mut out, "git_email", &self.identity.git_email);
        push_kv_str(&mut out, "github_user", &self.identity.github_user);

        out.push_str("\n[network]\n");
        push_kv_str(&mut out, "tier2_network", &self.network.tier2_network);

        out.push_str("\n[agents]\n");
        out.push_str(&format!("hide_ai_traces = {}\n", self.agents.hide_ai_traces));
        push_kv_str(&mut out, "boundary_mode", &self.agents.boundary_mode);
        out.push_str(&format!(
            "confirm_multi_file_edits = {}\n",
            self.agents.confirm_multi_file_edits
        ));
        out.push_str(&format!("environment_facts = {}\n", self.agents.environment_facts));

        out.push_str("\n[compat]\n");
        out.push_str(&format!("cmd_shim = {}\n", self.compat.cmd_shim));

        out.push_str("\n[workspace]\n");
        push_kv_str(&mut out, "drive_letter", &self.drive_letter);

        out.push_str("\n[window]\n");
        push_kv_str(&mut out, "title_bar", self.title_bar.as_str());

        out.push_str("\n[watcher]\n");
        out.push_str(&format!("end_repeat_offenders = {}\n", self.end_repeat_offenders));

        out.push_str("\n[limits]\n");
        out.push_str(&format!("memory_warn = {}\n", self.limits.memory_warn.to_toml()));
        out.push_str(&format!("memory_max = {}\n", self.limits.memory_max.to_toml()));
        out.push_str(&format!("processes_warn = {}\n", self.limits.processes_warn));
        out.push_str(&format!("processes_max = {}\n", self.limits.processes_max));
        out
    }

    fn apply_key(
        &mut self,
        section: &str,
        key: &str,
        val: TomlValue,
        line_no: usize,
    ) -> Result<(), String> {
        if let Some(w) = unknown_key_warning(section, key, line_no) {
            // L7: an unknown or removed key never stops code-sbx, it only warns (one line per key, once per
            // process: the file is parsed more than once per launch)
            if first_time(&w) {
                eprintln!("code-sbx: WARNING {w}");
            }
            return Ok(());
        }
        match (section, key) {
            ("identity", "git_name") => self.identity.git_name = val.into_string(line_no)?,
            ("identity", "git_email") => self.identity.git_email = val.into_string(line_no)?,
            ("identity", "github_user") => self.identity.github_user = val.into_string(line_no)?,
            ("network", "tier2_network") => {
                let v = val.into_string(line_no)?;
                // M3: only internet access is implemented; an offline value would be silently ignored
                match v.as_str() {
                    "internet_only" => self.network.tier2_network = v,
                    _ => {
                        return Err(format!(
                            "line {line_no}: invalid tier2_network `{v}`: only \"internet_only\" is supported \
                             (an offline mode does not exist yet; remove the line or set \"internet_only\")"
                        ))
                    }
                }
            }
            ("agents", "hide_ai_traces") => self.agents.hide_ai_traces = val.into_bool(line_no)?,
            ("agents", "boundary_mode") => self.agents.boundary_mode = val.into_string(line_no)?,
            ("agents", "confirm_multi_file_edits") => {
                self.agents.confirm_multi_file_edits = val.into_bool(line_no)?;
            }
            ("agents", "environment_facts") => {
                // anything but a boolean is not an error: warn and use the default (false)
                self.agents.environment_facts = match val {
                    TomlValue::Bool(b) => b,
                    _ => {
                        eprintln!(
                            "code-sbx: WARNING sandbox.toml line {line_no}: environment_facts must be true or false; using false"
                        );
                        false
                    }
                };
            }
            ("compat", "cmd_shim") => {
                // anything but a boolean is not an error: warn and use the default (true)
                self.compat.cmd_shim = match val {
                    TomlValue::Bool(b) => b,
                    _ => {
                        eprintln!("code-sbx: WARNING sandbox.toml line {line_no}: cmd_shim must be true or false; using true");
                        true
                    }
                };
            }
            ("workspace", "drive_letter") => {
                let v = val.into_string(line_no)?;
                let t = v.trim().trim_end_matches(':');
                let mut cs = t.chars();
                match (cs.next(), cs.next()) {
                    (Some(c), None) if c.is_ascii_alphabetic() => {
                        self.drive_letter = c.to_ascii_uppercase().to_string();
                    }
                    _ => {
                        return Err(format!(
                            "line {line_no}: invalid drive_letter `{v}` (expected a single letter)"
                        ))
                    }
                }
            }
            ("window", "title_bar") => {
                let v = val.into_string(line_no)?;
                // an unknown value is not an error: warn and use "auto"
                self.title_bar = crate::theme::TitleBarMode::parse(&v).unwrap_or_else(|w| {
                    eprintln!("code-sbx: WARNING sandbox.toml line {line_no}: {w}");
                    crate::theme::TitleBarMode::Auto
                });
            }
            ("watcher", "end_repeat_offenders") => {
                // anything but a boolean is not an error: warn and use the default (true)
                self.end_repeat_offenders = match val {
                    TomlValue::Bool(b) => b,
                    _ => {
                        eprintln!(
                            "code-sbx: WARNING sandbox.toml line {line_no}: end_repeat_offenders must be true or false; using true"
                        );
                        true
                    }
                };
            }
            ("limits", k @ ("memory_warn" | "memory_max")) => {
                let (def, floor) = if k == "memory_warn" {
                    (LimitsConfig::default().memory_warn, MEMORY_WARN_FLOOR)
                } else {
                    (LimitsConfig::default().memory_max, MEMORY_MAX_FLOOR)
                };
                // invalid: warn and use the default, like the other keys
                let v = MemoryValue::parse(&val).unwrap_or_else(|| {
                    eprintln!(
                        "code-sbx: WARNING sandbox.toml line {line_no}: {k} must be a size in MB (e.g. 8192), a \
                         percentage of the memory (e.g. \"50%\") or 0 (off); using the default"
                    );
                    def
                });
                if let MemoryValue::Mb(n) = v {
                    if n << 20 < floor {
                        eprintln!(
                            "code-sbx: WARNING sandbox.toml line {line_no}: {k} {n} MB is below the minimum of {} MB; \
                             using {} MB",
                            floor >> 20,
                            floor >> 20
                        );
                    }
                }
                if k == "memory_warn" {
                    self.limits.memory_warn = v;
                } else {
                    self.limits.memory_max = v;
                }
            }
            ("limits", k @ ("processes_warn" | "processes_max")) => {
                let def = if k == "processes_warn" {
                    LimitsConfig::default().processes_warn
                } else {
                    LimitsConfig::default().processes_max
                };
                let n = match &val {
                    TomlValue::Int(n) => u32::try_from(*n).ok(),
                    TomlValue::Str(s) => s.trim().parse::<u32>().ok(),
                    _ => None,
                }
                .unwrap_or_else(|| {
                    eprintln!(
                        "code-sbx: WARNING sandbox.toml line {line_no}: {k} must be a number of processes or 0 (off); \
                         using {def}"
                    );
                    def
                });
                if k == "processes_warn" {
                    self.limits.processes_warn = n;
                } else if n != 0 && n < PROCESSES_MAX_FLOOR {
                    eprintln!(
                        "code-sbx: WARNING sandbox.toml line {line_no}: processes_max {n} is below the minimum of \
                         {PROCESSES_MAX_FLOOR}; using {PROCESSES_MAX_FLOOR}"
                    );
                    self.limits.processes_max = PROCESSES_MAX_FLOOR;
                } else {
                    self.limits.processes_max = n;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug)]
enum TomlValue {
    Str(String),
    Bool(bool),
    Int(i64),
    Array,
}

impl TomlValue {
    fn into_string(self, line_no: usize) -> Result<String, String> {
        match self {
            TomlValue::Str(s) => Ok(s),
            _ => Err(format!("line {line_no}: expected string")),
        }
    }

    fn into_bool(self, line_no: usize) -> Result<bool, String> {
        match self {
            TomlValue::Bool(b) => Ok(b),
            _ => Err(format!("line {line_no}: expected boolean")),
        }
    }

}

enum TomlItem {
    Section(String),
    KeyValue(String, TomlValue),
}

fn strip_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn tokenize_toml(input: &str) -> Result<Vec<(usize, TomlItem)>, String> {
    let mut items = Vec::new();
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0;
    let mut section = String::new();

    while idx < lines.len() {
        let line_no = idx + 1;
        let clean = strip_comment(lines[idx]).trim();
        idx += 1;
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') {
            let name = clean[1..clean.len() - 1].trim().to_string();
            section.clone_from(&name);
            items.push((line_no, TomlItem::Section(name)));
            continue;
        }
        let Some((k, v)) = clean.split_once('=') else {
            return Err(format!("line {line_no}: expected key = value"));
        };
        let key = k.trim().trim_matches('"').to_string();
        let mut val_buf = v.trim().to_string();

        // Support multi-line arrays `[...]`
        if val_buf.starts_with('[') && !has_closing_bracket(&val_buf) {
            while idx < lines.len() {
                let next = strip_comment(lines[idx]).trim();
                idx += 1;
                val_buf.push(' ');
                val_buf.push_str(next);
                if has_closing_bracket(&val_buf) {
                    break;
                }
            }
        }

        let val = match parse_value(&val_buf, line_no) {
            Ok(v) => v,
            // [limits]: an unquoted value (`50%`, `8GB`, `50.5`) is read as text, so the key's own check
            // applies (accepted or warning + default) instead of refusing the whole file
            Err(_) if section == "limits" && !val_buf.is_empty() => TomlValue::Str(val_buf.trim().to_string()),
            Err(e) => return Err(e),
        };
        items.push((line_no, TomlItem::KeyValue(key, val)));
    }
    Ok(items)
}

fn has_closing_bracket(s: &str) -> bool {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            ']' if !in_dq && !in_sq => return true,
            _ => {}
        }
    }
    false
}

fn parse_value(raw: &str, line_no: usize) -> Result<TomlValue, String> {
    let s = raw.trim();
    if s == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if s == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if let Ok(n) = s.replace('_', "").parse::<i64>() {
        if s.bytes().next().is_some_and(|b| b.is_ascii_digit() || b == b'-' || b == b'+') {
            return Ok(TomlValue::Int(n));
        }
    }
    if s.starts_with('[') && s.ends_with(']') {
        // no current key takes an array (only the removed `[extensions] default` did); still checked for syntax
        for elem in split_array_elements(s[1..s.len() - 1].trim()) {
            let trimmed = elem.trim();
            if !trimmed.is_empty() {
                parse_toml_string(trimmed, line_no)?;
            }
        }
        return Ok(TomlValue::Array);
    }
    Ok(TomlValue::Str(parse_toml_string(s, line_no)?))
}

fn split_array_elements(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            ',' if !in_dq && !in_sq => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn parse_toml_string(s: &str, line_no: usize) -> Result<String, String> {
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err(format!("line {line_no}: trailing backslash in string")),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        Ok(s[1..s.len() - 1].to_string())
    } else {
        Err(format!("line {line_no}: invalid value `{s}`"))
    }
}

fn format_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(&format_toml_str(val));
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_template_parses_and_roundtrips() {
        let parsed = SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).expect("parse default");
        assert!(parsed.agents.hide_ai_traces);
        assert_eq!(parsed.agents.boundary_mode, "block");
        assert!(!parsed.agents.confirm_multi_file_edits);
        assert_eq!(parsed, SandboxConfig::default(), "the shipped file holds the defaults");

        let serialized = parsed.to_toml();
        let reparsed = SandboxConfig::parse_toml(&serialized).expect("reparse");
        assert_eq!(parsed, reparsed);
        // every key the shipped file or the serializer writes is a known key (no warning)
        for text in [DEFAULT_SANDBOX_TOML, serialized.as_str()] {
            let mut section = String::new();
            for (line_no, item) in tokenize_toml(text).unwrap() {
                match item {
                    TomlItem::Section(s) => section = s,
                    TomlItem::KeyValue(k, _) => assert_eq!(unknown_key_warning(&section, &k, line_no), None, "[{section}] {k}"),
                }
            }
        }
    }

    #[test]
    fn unknown_and_removed_keys_warn_but_never_fail() {
        // an old sandbox.toml (as written by M001-M009) still loads
        let old = "[branding]\napp_name = \"code-sbx\"\n[editor]\nwindow_title = \"x\"\nauto_create_venv_on_enter = false\n\
                   [extensions]\ndefault = [\"a.b\", \"c.d\"]\n[agents]\ncleanup_on_exit = false\nhide_ai_traces = false\n\
                   [compat]\ntier2_shell = \"cmd\"\n[env]\nFOO = \"bar\"\n";
        let c = SandboxConfig::parse_toml(old).expect("an old file loads");
        assert!(!c.agents.hide_ai_traces, "known keys next to removed ones still apply");
        let w = |s: &str, k: &str| unknown_key_warning(s, k, 7);
        for (s, k) in [("branding", "app_name"), ("editor", "window_title"), ("extensions", "default"), ("env", "FOO"), ("agents", "cleanup_on_exit"), ("compat", "tier2_shell")] {
            let m = w(s, k).unwrap();
            assert!(m.contains("no longer used") && m.contains(&format!("[{s}] {k}")) && m.contains("line 7"), "{m}");
        }
        for (s, k) in [("agents", "hide_ai_trace"), ("limits", "memory"), ("nosuch", "x"), ("", "top")] {
            let m = w(s, k).unwrap();
            assert!(m.contains("unknown setting") && m.contains(k), "{m}");
        }
        assert_eq!(w("limits", "memory_max"), None);
        assert_eq!(w("watcher", "end_repeat_offenders"), None);
        // a typo is ignored: the default stays
        let c = SandboxConfig::parse_toml("[watcher]\nend_repeat_offender = false\n").unwrap();
        assert!(c.end_repeat_offenders);
    }

    #[test]
    fn unquoted_limit_values_never_refuse_the_file() {
        let p = |body: &str| SandboxConfig::parse_toml(&format!("[limits]\n{body}\n")).expect(body).limits;
        assert_eq!(p("memory_max = 50%").memory_max, MemoryValue::Percent(50));
        assert_eq!(p("memory_warn = 30 %").memory_warn, MemoryValue::Percent(30));
        assert_eq!(p("memory_max = 8192MB").memory_max, MemoryValue::Mb(8192));
        // not understood: warning + default
        assert_eq!(p("memory_max = 8GB").memory_max, MemoryValue::Percent(75));
        assert_eq!(p("memory_max = 50.5").memory_max, MemoryValue::Percent(75));
        assert_eq!(p("memory_warn = lots").memory_warn, MemoryValue::Percent(50));
        assert_eq!(p("processes_max = 5e2").processes_max, 500);
        assert_eq!(p("processes_warn = many").processes_warn, 150);
        // other sections keep the strict syntax
        assert!(SandboxConfig::parse_toml("[window]\ntitle_bar = dark\n").is_err());
    }

    #[test]
    fn processes_max_has_a_floor_and_warnings_print_once() {
        let p = |body: &str| SandboxConfig::parse_toml(&format!("[limits]\n{body}\n")).unwrap().limits;
        assert_eq!(p("processes_max = 10").processes_max, PROCESSES_MAX_FLOOR);
        assert_eq!(p("processes_max = 64").processes_max, 64);
        assert_eq!(p("processes_max = 0").processes_max, 0, "off stays off");
        assert_eq!(p("processes_warn = 10").processes_warn, 10, "a low warning level is allowed");
        let m = "test-only message for first_time";
        assert!(first_time(m));
        assert!(!first_time(m));
    }

    #[test]
    fn limits_default_to_the_decided_values_and_resolve_with_floors() {
        let d = LimitsConfig::default();
        assert_eq!(d, LimitsConfig { memory_warn: MemoryValue::Percent(50), memory_max: MemoryValue::Percent(75), processes_warn: 150, processes_max: 500 });
        assert_eq!(SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap().limits, d);
        const GB: u64 = 1 << 30;
        // 14 GB host (the test PC): 50 % = 7 GB, 75 % = 10.5 GB
        let r = d.resolve(14 * GB);
        assert_eq!((r.memory_warn, r.memory_max, r.processes_warn, r.processes_max), (7 * GB, 14 * GB * 75 / 100, 150, 500));
        // 8 GB host: 4 GB / 6 GB
        let r = d.resolve(8 * GB);
        assert_eq!((r.memory_warn, r.memory_max), (4 * GB, 6 * GB));
        // 4 GB host: 2 GB / 3 GB -> both floors
        let r = d.resolve(4 * GB);
        assert_eq!((r.memory_warn, r.memory_max), (MEMORY_WARN_FLOOR, MEMORY_MAX_FLOOR));
        // 64 GB host: 32 GB / 48 GB
        let r = d.resolve(64 * GB);
        assert_eq!((r.memory_warn, r.memory_max), (32 * GB, 48 * GB));
        // the warning stays below the hard limit for every RAM size (floors included)
        for mb in (1u64..=2048).chain([4096, 6000, 8192, 10_000, 16_384, 1 << 20]) {
            let r = d.resolve(mb << 20);
            assert!(r.memory_warn < r.memory_max, "{mb} MB: {} !< {}", r.memory_warn, r.memory_max);
        }        // off stays off; absolute MB below the floor is raised
        let c = LimitsConfig { memory_warn: MemoryValue::Off, memory_max: MemoryValue::Mb(1000), processes_warn: 0, processes_max: 0 };
        let r = c.resolve(14 * GB);
        assert_eq!((r.memory_warn, r.memory_max, r.processes_warn, r.processes_max), (0, MEMORY_MAX_FLOOR, 0, 0));
        assert_eq!(MemoryValue::Mb(8192).bytes(14 * GB, MEMORY_MAX_FLOOR), 8 * GB);
    }

    #[test]
    fn limit_values_parse_mb_percent_and_off_and_invalid_means_default() {
        let p = |body: &str| SandboxConfig::parse_toml(&format!("[limits]\n{body}\n")).unwrap().limits;
        assert_eq!(p("memory_max = 8192").memory_max, MemoryValue::Mb(8192));
        assert_eq!(p("memory_max = \"8192\"").memory_max, MemoryValue::Mb(8192));
        assert_eq!(p("memory_max = \"8192 MB\"").memory_max, MemoryValue::Mb(8192));
        assert_eq!(p("memory_max = \"8192MB\"").memory_max, MemoryValue::Mb(8192));
        assert_eq!(p("memory_max = 8_192").memory_max, MemoryValue::Mb(8192));
        assert_eq!(p("memory_max = \"60%\"").memory_max, MemoryValue::Percent(60));
        assert_eq!(p("memory_max = \" 60 % \"").memory_max, MemoryValue::Percent(60));
        assert_eq!(p("memory_max = 0").memory_max, MemoryValue::Off);
        assert_eq!(p("memory_max = \"0\"").memory_max, MemoryValue::Off);
        assert_eq!(p("memory_max = \"0%\"").memory_max, MemoryValue::Off);
        assert_eq!(p("memory_warn = \"30%\"").memory_warn, MemoryValue::Percent(30));
        for bad in ["-5", "\"101%\"", "\"lots\"", "\"8 GB\"", "true", "[\"1\"]", "\"%\"", "\"-1%\""] {
            assert_eq!(p(&format!("memory_max = {bad}")).memory_max, MemoryValue::Percent(75), "{bad}");
            assert_eq!(p(&format!("memory_warn = {bad}")).memory_warn, MemoryValue::Percent(50), "{bad}");
        }
        assert_eq!(p("processes_max = 800").processes_max, 800);
        assert_eq!(p("processes_max = \"800\"").processes_max, 800);
        assert_eq!(p("processes_warn = 0").processes_warn, 0);
        for bad in ["-1", "\"many\"", "true", "5000000000"] {
            assert_eq!(p(&format!("processes_max = {bad}")).processes_max, 500, "{bad}");
            assert_eq!(p(&format!("processes_warn = {bad}")).processes_warn, 150, "{bad}");
        }
        // round trip of every form
        let c = SandboxConfig {
            limits: LimitsConfig { memory_warn: MemoryValue::Mb(3000), memory_max: MemoryValue::Off, processes_warn: 0, processes_max: 80 },
            ..SandboxConfig::default()
        };
        assert_eq!(SandboxConfig::parse_toml(&c.to_toml()).unwrap(), c);
        // sandbox.local.toml overrides one value, the others stay
        let mut c = SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap();
        c.merge_from("[limits]\nmemory_max = \"75%\"\n").unwrap();
        assert_eq!(c.limits, LimitsConfig { memory_max: MemoryValue::Percent(75), ..LimitsConfig::default() });
    }

    #[test]
    fn local_override_merges_selectively() {
        let mut cfg = SandboxConfig::default();
        cfg.merge_from(
            r#"
            [identity]
            git_name = "Ihsan"
            git_email = "ihsan@example.com"

            [extensions]
            default = [
                "ms-python.python",
                "ms-python.debugpy",
            ]

            [network]
            tier2_network = "internet_only"

            [env]
            CUSTOM_VAR = "C:\\tools\\bin"
            "#,
        )
        .expect("merge");

        assert_eq!(cfg.identity.git_name, "Ihsan");
        assert_eq!(cfg.identity.git_email, "ihsan@example.com");
        // the removed [extensions] and [env] sections are only warned about
        assert_eq!(cfg.network.tier2_network, "internet_only");
        assert!(cfg.agents.hide_ai_traces);

        let rt = SandboxConfig::parse_toml(&cfg.to_toml()).expect("roundtrip");
        assert_eq!(cfg, rt);
    }

    #[test]
    fn tier2_network_validation() {
        let mut cfg = SandboxConfig::default();
        assert_eq!(cfg.network.tier2_network, "internet_only");

        cfg.merge_from("[network]\ntier2_network = \"internet_only\"\n")
            .expect("internet_only accepted");
        assert_eq!(cfg.network.tier2_network, "internet_only");

        // M3: offline values are refused (they would be ignored), so is anything else
        for v in ["offline", "off", "Offline", "", "full_access", "internet_only "] {
            let err = cfg
                .merge_from(&format!("[network]\ntier2_network = \"{v}\"\n"))
                .unwrap_err();
            assert!(err.contains("invalid tier2_network") && err.contains("only \"internet_only\""), "{v}: {err}");
            assert_eq!(cfg.network.tier2_network, "internet_only");
        }
    }

    #[test]
    fn title_bar_setting_defaults_to_auto_and_an_unknown_value_falls_back() {
        use crate::theme::TitleBarMode;
        assert_eq!(SandboxConfig::default().title_bar, TitleBarMode::Auto);
        assert_eq!(SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap().title_bar, TitleBarMode::Auto);
        for (v, want) in [("auto", TitleBarMode::Auto), ("dark", TitleBarMode::Dark), ("light", TitleBarMode::Light), ("system", TitleBarMode::System)] {
            let c = SandboxConfig::parse_toml(&format!("[window]\ntitle_bar = \"{v}\"\n")).unwrap();
            assert_eq!(c.title_bar, want, "{v}");
            assert_eq!(SandboxConfig::parse_toml(&c.to_toml()).unwrap().title_bar, want, "round trip {v}");
        }
        // unknown value: still loads, uses auto (the warning goes to stderr)
        let c = SandboxConfig::parse_toml("[window]\ntitle_bar = \"purple\"\n").unwrap();
        assert_eq!(c.title_bar, TitleBarMode::Auto);
        // a local override can set it back
        let mut c = SandboxConfig::parse_toml("[window]\ntitle_bar = \"dark\"\n").unwrap();
        c.merge_from("[window]\ntitle_bar = \"nonsense\"\n").unwrap();
        assert_eq!(c.title_bar, TitleBarMode::Auto);
    }

    #[test]
    fn end_repeat_offenders_defaults_to_true_and_an_invalid_value_means_true() {
        assert!(SandboxConfig::default().end_repeat_offenders);
        // the shipped template has the switch commented out: default
        assert!(SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap().end_repeat_offenders);
        assert!(DEFAULT_SANDBOX_TOML.contains("# end_repeat_offenders = true"));
        assert!(SandboxConfig::parse_toml("[watcher]\n").unwrap().end_repeat_offenders);
        let off = SandboxConfig::parse_toml("[watcher]\nend_repeat_offenders = false\n").unwrap();
        assert!(!off.end_repeat_offenders);
        assert!(!SandboxConfig::parse_toml(&off.to_toml()).unwrap().end_repeat_offenders, "round trip");
        assert!(SandboxConfig::parse_toml("[watcher]\nend_repeat_offenders = true\n").unwrap().end_repeat_offenders);
        // invalid (a string, a number-like word): still loads, true (the warning goes to stderr)
        for bad in ["\"false\"", "\"maybe\"", "[\"x\"]"] {
            let c = SandboxConfig::parse_toml(&format!("[watcher]\nend_repeat_offenders = {bad}\n")).unwrap();
            assert!(c.end_repeat_offenders, "{bad}");
        }
        // a local override can switch it off, and a broken override puts it back to true
        let mut c = SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap();
        c.merge_from("[watcher]\nend_repeat_offenders = false\n").unwrap();
        assert!(!c.end_repeat_offenders);
        c.merge_from("[watcher]\nend_repeat_offenders = \"x\"\n").unwrap();
        assert!(c.end_repeat_offenders);
    }

    #[test]
    fn environment_facts_defaults_to_false_and_an_invalid_value_means_false() {
        assert!(!SandboxConfig::default().agents.environment_facts);
        assert!(!SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap().agents.environment_facts);
        assert!(DEFAULT_SANDBOX_TOML.contains("# environment_facts = false"));
        let on = SandboxConfig::parse_toml("[agents]\nenvironment_facts = true\n").unwrap();
        assert!(on.agents.environment_facts);
        assert!(SandboxConfig::parse_toml(&on.to_toml()).unwrap().agents.environment_facts, "round trip");
        for bad in ["\"true\"", "[\"x\"]"] {
            let c = SandboxConfig::parse_toml(&format!("[agents]\nenvironment_facts = {bad}\n")).unwrap();
            assert!(!c.agents.environment_facts, "{bad}");
        }
        // sandbox.local.toml switches it on (the A/B toggle)
        let mut c = SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap();
        c.merge_from("[agents]\nenvironment_facts = true\n").unwrap();
        assert!(c.agents.environment_facts);
    }

    #[test]
    fn cmd_shim_defaults_to_true_and_an_invalid_value_means_true() {
        assert!(SandboxConfig::default().compat.cmd_shim);
        assert!(SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap().compat.cmd_shim);
        assert!(DEFAULT_SANDBOX_TOML.contains("# cmd_shim = true"));
        let off = SandboxConfig::parse_toml("[compat]\ncmd_shim = false\n").unwrap();
        assert!(!off.compat.cmd_shim);
        assert!(!SandboxConfig::parse_toml(&off.to_toml()).unwrap().compat.cmd_shim, "round trip");
        for bad in ["\"false\"", "[\"x\"]"] {
            let c = SandboxConfig::parse_toml(&format!("[compat]\ncmd_shim = {bad}\n")).unwrap();
            assert!(c.compat.cmd_shim, "{bad}");
        }
        // sandbox.local.toml switches it off
        let mut c = SandboxConfig::parse_toml(DEFAULT_SANDBOX_TOML).unwrap();
        c.merge_from("[compat]\ncmd_shim = false\n").unwrap();
        assert!(!c.compat.cmd_shim);
    }
}
