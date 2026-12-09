//! Title bar colours of the code-sbx window (M009 acceptance fix 2).
//!
//! The IDE page (top-level document of the IDE origin only) observes VS Code's theme and posts ONE fixed
//! message shape, `{"type":"codesbx-theme","kind":"dark|light|hc-dark|hc-light","bg":"#rrggbb","fg":"#rrggbb"}`.
//! The host accepts it from the top-level IDE document only (same source rule as the paste request),
//! parses it strictly (length, exact keys, fixed kinds, `#rrggbb` colours), applies at most 4 changes per
//! second (the newest one is kept while it waits) and uses it for exactly three things: the DWM title bar
//! attributes of our own window (dark mode, caption colour, text colour) and the WebView2 preferred colour
//! scheme. This channel changes colours only; nothing else is done with it.
//!
//! `sandbox.toml` `[window] title_bar` overrides the automatic matching: `auto` (default), `dark`, `light`,
//! `system` (leave Windows and WebView2 alone).

use std::time::{Duration, Instant};

use crate::minijson::Json;

/// `[window] title_bar` of `sandbox.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TitleBarMode {
    /// follow the VS Code theme
    #[default]
    Auto,
    Dark,
    Light,
    /// no override at all: Windows and WebView2 defaults
    System,
}

impl TitleBarMode {
    /// A known value (case-insensitive, trimmed) or `Err` with the text of the warning (the caller then
    /// uses `Auto`).
    pub fn parse(v: &str) -> Result<Self, String> {
        match v.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            "system" => Ok(Self::System),
            _ => Err(format!("unknown [window] title_bar `{v}` (expected auto, dark, light or system); using \"auto\"")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dark,
    Light,
    HcDark,
    HcLight,
}

impl Kind {
    pub fn is_dark(self) -> bool {
        matches!(self, Self::Dark | Self::HcDark)
    }
}

pub type Rgb = (u8, u8, u8);

/// A validated theme message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeMsg {
    pub kind: Kind,
    pub bg: Rgb,
    pub fg: Rgb,
}

/// A message longer than this is refused unread (the real one is about 70 bytes).
pub const MAX_MESSAGE_BYTES: usize = 160;
/// Start of every theme message as `WebMessageAsJson` (the page posts the keys in this order).
pub const MESSAGE_PREFIX: &str = r#"{"type":"codesbx-theme""#;
/// At most this many applied changes per second (4/s); in between, only the newest message is kept.
pub const MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Whether `json` is meant to be a theme message (it is then judged by [`parse_message`] and never
/// recorded as an ordinary page message).
pub fn is_theme_candidate(json: &str) -> bool {
    json.starts_with(MESSAGE_PREFIX)
}

/// `#rrggbb` (exactly 7 bytes, hex digits of either case); nothing else (no names, no `#rgb`, no alpha).
pub fn parse_hex_color(s: &str) -> Option<Rgb> {
    let b = s.as_bytes();
    if b.len() != 7 || b[0] != b'#' || !b[1..].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let v = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).ok();
    Some((v(1)?, v(3)?, v(5)?))
}

fn parse_kind(s: &str) -> Option<Kind> {
    match s {
        "dark" => Some(Kind::Dark),
        "light" => Some(Kind::Light),
        "hc-dark" => Some(Kind::HcDark),
        "hc-light" => Some(Kind::HcLight),
        _ => None,
    }
}

/// Strict parse of the one message shape: at most [`MAX_MESSAGE_BYTES`], a JSON object with exactly the
/// four keys `type` (= `codesbx-theme`), `kind`, `bg`, `fg` and no others, values as described above.
pub fn parse_message(json: &str) -> Result<ThemeMsg, &'static str> {
    if json.len() > MAX_MESSAGE_BYTES {
        return Err("too long");
    }
    let Ok(Json::Obj(members)) = Json::parse(json) else { return Err("not a JSON object") };
    if members.len() != 4 {
        return Err("wrong number of keys");
    }
    let mut seen = [false; 4];
    let (mut kind, mut bg, mut fg) = (None, None, None);
    for (k, v) in &members {
        let Json::Str(s) = v else { return Err("a value is not a string") };
        let slot = match k.as_str() {
            "type" => {
                if s != "codesbx-theme" {
                    return Err("wrong type");
                }
                0
            }
            "kind" => {
                kind = parse_kind(s);
                1
            }
            "bg" => {
                bg = parse_hex_color(s);
                2
            }
            "fg" => {
                fg = parse_hex_color(s);
                3
            }
            _ => return Err("unknown key"),
        };
        if std::mem::replace(&mut seen[slot], true) {
            return Err("duplicate key");
        }
    }
    match (kind, bg, fg) {
        (Some(kind), Some(bg), Some(fg)) if seen.iter().all(|s| *s) => Ok(ThemeMsg { kind, bg, fg }),
        _ => Err("a value is invalid"),
    }
}

/// Rate limit with coalescing: a message is applied at once when the last application is at least
/// [`MIN_INTERVAL`] ago, otherwise it replaces the pending one and `due` hands it out later.
#[derive(Debug, Default)]
pub struct ThemeGate {
    last: Option<Instant>,
    pending: Option<ThemeMsg>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Offer {
    /// apply this now
    Apply(ThemeMsg),
    /// kept; ask `due` again after this long
    Wait(Duration),
}

impl ThemeGate {
    pub fn offer(&mut self, now: Instant, msg: ThemeMsg) -> Offer {
        match self.last {
            Some(l) if now.saturating_duration_since(l) < MIN_INTERVAL => {
                self.pending = Some(msg);
                Offer::Wait(MIN_INTERVAL - now.saturating_duration_since(l))
            }
            _ => {
                self.last = Some(now);
                self.pending = None;
                Offer::Apply(msg)
            }
        }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The kept message, once the interval has passed.
    pub fn due(&mut self, now: Instant) -> Option<ThemeMsg> {
        let l = self.last?;
        if self.pending.is_some() && now.saturating_duration_since(l) >= MIN_INTERVAL {
            self.last = Some(now);
            return self.pending.take();
        }
        None
    }
}

/// What the window applies: DWM dark mode, caption/text colours (`None` = the Windows default) and the
/// WebView2 colour scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    pub dark: bool,
    pub caption: Option<Rgb>,
    pub text: Option<Rgb>,
    pub scheme: Scheme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Auto,
    Light,
    Dark,
}

impl Scheme {
    /// COREWEBVIEW2_PREFERRED_COLOR_SCHEME_*
    pub fn raw(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }
    }
}

/// The look for a fixed mode (`None` = nothing to apply: `auto` waits for a message, `system` leaves
/// everything alone).
pub fn fixed_look(mode: TitleBarMode) -> Option<Look> {
    match mode {
        TitleBarMode::Dark => Some(Look { dark: true, caption: None, text: None, scheme: Scheme::Dark }),
        TitleBarMode::Light => Some(Look { dark: false, caption: None, text: None, scheme: Scheme::Light }),
        TitleBarMode::Auto | TitleBarMode::System => None,
    }
}

pub fn look_for(msg: &ThemeMsg) -> Look {
    Look {
        dark: msg.kind.is_dark(),
        caption: Some(msg.bg),
        text: Some(msg.fg),
        scheme: if msg.kind.is_dark() { Scheme::Dark } else { Scheme::Light },
    }
}

/// Dark and light page backgrounds used before the page's own theme colour is known (never transparent).
pub const DARK_BACKGROUND: Rgb = (0x1e, 0x1e, 0x1e);
pub const LIGHT_BACKGROUND: Rgb = (0xff, 0xff, 0xff);

/// The window / WebView2 default background for a look: the page's own title bar colour when it sent one,
/// else dark or light by the look.
pub fn background_for(look: &Look) -> Rgb {
    look.caption.unwrap_or(if look.dark { DARK_BACKGROUND } else { LIGHT_BACKGROUND })
}

/// The background before any look is applied: dark for `auto` and `dark`, white for `light` and `system`.
pub fn initial_background(mode: TitleBarMode) -> Rgb {
    match mode {
        TitleBarMode::Auto | TitleBarMode::Dark => DARK_BACKGROUND,
        TitleBarMode::Light | TitleBarMode::System => LIGHT_BACKGROUND,
    }
}

/// COLORREF (0x00BBGGRR) of a colour.
pub fn colorref((r, g, b): Rgb) -> u32 {
    u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16)
}

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
/// DWMWA_COLOR_DEFAULT: the colour the system would use
const DWMWA_COLOR_DEFAULT: u32 = 0xFFFF_FFFF;

/// Set the DWM attributes of our own window. Windows 10 lacks the colour attributes (Windows 11 build 22000+);
/// a failed call is reported in the returned text and is not an error: the title bar then keeps what it had.
///
/// # Safety
/// `hwnd` must be a window handle of this process (our own top-level window).
pub unsafe fn apply_dwm(hwnd: windows_sys::Win32::Foundation::HWND, look: &Look) -> String {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    let set = |attr: u32, value: u32| -> i32 {
        // SAFETY: `value` outlives the call, size matches the 4-byte attributes
        unsafe { DwmSetWindowAttribute(hwnd, attr, (&raw const value).cast(), 4) }
    };
    let dark = set(DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(look.dark));
    let cap = set(DWMWA_CAPTION_COLOR, look.caption.map_or(DWMWA_COLOR_DEFAULT, colorref));
    let txt = set(DWMWA_TEXT_COLOR, look.text.map_or(DWMWA_COLOR_DEFAULT, colorref));
    format!(
        "dark={} (hr=0x{:08X}) caption {} (hr=0x{:08X}) text {} (hr=0x{:08X})",
        look.dark,
        dark as u32,
        look.caption.map_or("default", |_| "set"),
        cap as u32,
        look.text.map_or("default", |_| "set"),
        txt as u32
    )
}

/// The page script (`theme_script.js`): finds the workbench element, which carries the theme class.
const THEME_TEMPLATE: &str = include_str!("theme_script.js");

/// The script for the top-level IDE document (added with the lockdown script). `ide_origin` has no
/// trailing slash. It only observes class and style changes and posts the one message shape.
pub fn theme_script(ide_origin: &str) -> String {
    THEME_TEMPLATE.replace("__IDE_ORIGIN__", ide_origin.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r##"{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1e","fg":"#CCCCCC"}"##;

    #[test]
    fn the_one_shape_is_accepted_and_parsed() {
        let m = parse_message(GOOD).unwrap();
        assert_eq!(m, ThemeMsg { kind: Kind::Dark, bg: (0x1e, 0x1e, 0x1e), fg: (0xcc, 0xcc, 0xcc) });
        assert!(is_theme_candidate(GOOD));
        // key order does not matter, the kinds are fixed
        let t = r##"{"fg":"#000000","bg":"#ffffff","kind":"hc-light","type":"codesbx-theme"}"##;
        assert_eq!(parse_message(t).unwrap().kind, Kind::HcLight);
        for (k, want) in [("light", Kind::Light), ("hc-dark", Kind::HcDark)] {
            let j = GOOD.replace("\"dark\"", &format!("\"{k}\""));
            assert_eq!(parse_message(&j).unwrap().kind, want);
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let bad = [
            // wrong shapes
            r#"[]"#,
            r#"{}"#,
            r#"not json"#,
            // an extra key, a missing key, a duplicate key
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1e","fg":"#cccccc","x":"1"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1e"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1e","bg":"#1e1e1e"}"##,
            // wrong type, unknown kind, non-string values
            r##"{"type":"codesbx-paste-request","kind":"dark","bg":"#1e1e1e","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"purple","bg":"#1e1e1e","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":123,"fg":"#cccccc"}"##,
            // colours: short form, alpha, names, functions, no hash, junk, whitespace
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#fff","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1eff","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"red","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"rgb(1,2,3)","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"1e1e1e0","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":"#zzzzzz","fg":"#cccccc"}"##,
            r##"{"type":"codesbx-theme","kind":"dark","bg":" #1e1e1e","fg":"#cccccc"}"##,
        ];
        for b in bad {
            assert!(parse_message(b).is_err(), "must be refused: {b}");
        }
        // too long: refused before parsing, even when it is otherwise valid
        let long = format!(r##"{{"type":"codesbx-theme","kind":"dark","bg":"#1e1e1e","fg":"#cccccc","pad":"{}"}}"##, "a".repeat(200));
        assert_eq!(parse_message(&long), Err("too long"));
        assert_eq!(parse_message(&format!("{GOOD}{}", " ".repeat(200))), Err("too long"));
    }

    #[test]
    fn hex_colours_are_strict() {
        assert_eq!(parse_hex_color("#0a1B2c"), Some((0x0a, 0x1b, 0x2c)));
        for b in ["", "#", "#12345", "#1234567", "123456", "#12345g", "#+12345", "\u{ff03}123456", "#１２３４５６"] {
            assert_eq!(parse_hex_color(b), None, "{b:?}");
        }
    }

    #[test]
    fn the_rate_limit_applies_four_per_second_and_coalesces() {
        let a = parse_message(GOOD).unwrap();
        let b = ThemeMsg { kind: Kind::Light, ..a };
        let c = ThemeMsg { kind: Kind::HcDark, ..a };
        let t0 = Instant::now();
        let mut g = ThemeGate::default();
        assert_eq!(g.offer(t0, a), Offer::Apply(a), "the first one is applied at once");
        // a burst inside the interval is kept, only the newest survives
        assert!(matches!(g.offer(t0 + Duration::from_millis(10), b), Offer::Wait(_)));
        assert!(matches!(g.offer(t0 + Duration::from_millis(20), c), Offer::Wait(w) if w <= MIN_INTERVAL));
        assert_eq!(g.due(t0 + Duration::from_millis(100)), None, "not yet");
        assert_eq!(g.due(t0 + MIN_INTERVAL), Some(c), "the newest one comes out once");
        assert_eq!(g.due(t0 + MIN_INTERVAL * 2), None, "and only once");
        // after the interval a new message is applied at once again
        assert_eq!(g.offer(t0 + MIN_INTERVAL * 3, b), Offer::Apply(b));
        // never more than 4 applications in any second, however many messages arrive
        let mut g = ThemeGate::default();
        let mut applied = 0;
        for ms in 0..1000u64 {
            let now = t0 + Duration::from_millis(ms);
            if matches!(g.offer(now, a), Offer::Apply(_)) {
                applied += 1;
            }
            if g.due(now).is_some() {
                applied += 1;
            }
        }
        assert!(applied <= 4, "applied {applied} in one second");
    }

    #[test]
    fn the_modes_parse_and_an_unknown_one_is_a_warning() {
        assert_eq!(TitleBarMode::parse("auto"), Ok(TitleBarMode::Auto));
        assert_eq!(TitleBarMode::parse(" Dark "), Ok(TitleBarMode::Dark));
        assert_eq!(TitleBarMode::parse("light"), Ok(TitleBarMode::Light));
        assert_eq!(TitleBarMode::parse("SYSTEM"), Ok(TitleBarMode::System));
        let w = TitleBarMode::parse("purple").unwrap_err();
        assert!(w.contains("purple") && w.contains("auto"), "{w}");
        assert_eq!(TitleBarMode::default(), TitleBarMode::Auto);
    }

    #[test]
    fn looks_follow_the_mode_and_the_message() {
        assert!(fixed_look(TitleBarMode::Auto).is_none() && fixed_look(TitleBarMode::System).is_none());
        let d = fixed_look(TitleBarMode::Dark).unwrap();
        assert!(d.dark && d.caption.is_none() && d.text.is_none() && d.scheme == Scheme::Dark);
        let l = fixed_look(TitleBarMode::Light).unwrap();
        assert!(!l.dark && l.scheme == Scheme::Light);
        let m = parse_message(GOOD).unwrap();
        let k = look_for(&m);
        assert!(k.dark && k.caption == Some((0x1e, 0x1e, 0x1e)) && k.text == Some((0xcc, 0xcc, 0xcc)) && k.scheme == Scheme::Dark);
        let hl = look_for(&ThemeMsg { kind: Kind::HcLight, ..m });
        assert!(!hl.dark && hl.scheme == Scheme::Light);
        assert_eq!(colorref((0x11, 0x22, 0x33)), 0x0033_2211);
        assert_eq!(Scheme::Auto.raw(), 0);
        assert_eq!(Scheme::Light.raw(), 1);
        assert_eq!(Scheme::Dark.raw(), 2);
    }

    #[test]
    fn the_script_only_observes_and_posts_the_one_shape() {
        let s = theme_script("http://127.0.0.1:47613/");
        assert!(s.contains("location.origin !== 'http://127.0.0.1:47613'") && s.contains("window.top !== window"));
        assert!(!s.contains("__IDE_ORIGIN__"));
        assert!(s.contains("MutationObserver") && s.contains("codesbx-theme"));
        // exactly one postMessage call, with exactly the four keys
        assert_eq!(s.matches("postMessage(").count(), 1);
        assert!(s.contains("{ type: 'codesbx-theme', kind: kind, bg: bg, fg: fg }"));
        for k in ["vs-dark", "hc-black", "hc-light"] {
            assert!(s.contains(k), "{k}");
        }
    }

    #[test]
    fn background_follows_the_look_and_the_mode() {
        let msg = ThemeMsg { kind: Kind::Dark, bg: (1, 2, 3), fg: (9, 9, 9) };
        assert_eq!(background_for(&look_for(&msg)), (1, 2, 3));
        assert_eq!(background_for(&fixed_look(TitleBarMode::Dark).unwrap()), DARK_BACKGROUND);
        assert_eq!(background_for(&fixed_look(TitleBarMode::Light).unwrap()), LIGHT_BACKGROUND);
        assert_eq!(initial_background(TitleBarMode::Auto), DARK_BACKGROUND);
        assert_eq!(initial_background(TitleBarMode::Dark), DARK_BACKGROUND);
        assert_eq!(initial_background(TitleBarMode::Light), LIGHT_BACKGROUND);
        assert_eq!(initial_background(TitleBarMode::System), LIGHT_BACKGROUND);
    }
}
