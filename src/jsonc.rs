#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Str(String),
    Atom,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    start: usize,
    end: usize,
}

pub fn format_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn lex_jsonc(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                let mut closed = false;
                while i + 1 < len {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated /* */ block comment in JSONC".to_string());
                }
                continue;
            }
        }

        let start = i;
        match b {
            b'{' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::LBrace,
                    start,
                    end: i,
                });
            }
            b'}' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::RBrace,
                    start,
                    end: i,
                });
            }
            b'[' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::LBracket,
                    start,
                    end: i,
                });
            }
            b']' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::RBracket,
                    start,
                    end: i,
                });
            }
            b':' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Colon,
                    start,
                    end: i,
                });
            }
            b',' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Comma,
                    start,
                    end: i,
                });
            }
            b'"' => {
                let (decoded, next_i) = parse_json_string_at(input, i)?;
                i = next_i;
                tokens.push(Token {
                    kind: TokKind::Str(decoded),
                    start,
                    end: i,
                });
            }
            _ => {
                while i < len {
                    let c = bytes[i];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'{' | b'}' | b'[' | b']' | b':' | b',' | b'"' | b'/')
                    {
                        break;
                    }
                    i += 1;
                }
                if i == start {
                    return Err(format!("unexpected byte `{}` at offset {start}", b as char));
                }
                tokens.push(Token {
                    kind: TokKind::Atom,
                    start,
                    end: i,
                });
            }
        }
    }

    Ok(tokens)
}

fn parse_json_string_at(input: &str, start_quote: usize) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut chars = input[start_quote + 1..].char_indices();
    while let Some((rel_idx, ch)) = chars.next() {
        if ch == '"' {
            return Ok((out, start_quote + 1 + rel_idx + 1));
        }
        if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err("unterminated escape in JSON string".to_string());
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        let Some((_, h)) = chars.next() else {
                            return Err("truncated \\u escape in JSON string".to_string());
                        };
                        hex.push(h);
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if (0xD800..0xDC00).contains(&code) {
                            // a high surrogate pairs with an immediately following `\uDC00..\uDFFF`
                            let mut ahead = chars.clone();
                            let low = (|| {
                                if ahead.next()?.1 != '\\' || ahead.next()?.1 != 'u' {
                                    return None;
                                }
                                let mut h = String::with_capacity(4);
                                for _ in 0..4 {
                                    h.push(ahead.next()?.1);
                                }
                                u32::from_str_radix(&h, 16).ok().filter(|l| (0xDC00..0xE000).contains(l))
                            })();
                            match low {
                                Some(lo) => {
                                    chars = ahead;
                                    out.push(char::from_u32(0x10000 + ((code - 0xD800) << 10) + (lo - 0xDC00)).unwrap_or('\u{FFFD}'));
                                }
                                None => out.push('\u{FFFD}'),
                            }
                        } else if (0xDC00..0xE000).contains(&code) {
                            out.push('\u{FFFD}');
                        } else if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    Err("unterminated JSON string".to_string())
}

fn value_end_token_idx(tokens: &[Token], start_idx: usize) -> Result<usize, String> {
    if start_idx >= tokens.len() {
        return Err("unexpected end of JSONC while reading value".to_string());
    }
    match tokens[start_idx].kind {
        TokKind::LBrace | TokKind::LBracket => {
            let mut depth = 0usize;
            let mut idx = start_idx;
            while idx < tokens.len() {
                match tokens[idx].kind {
                    TokKind::LBrace | TokKind::LBracket => depth += 1,
                    TokKind::RBrace | TokKind::RBracket => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Ok(idx);
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
            Err("unclosed object/array value in JSONC".to_string())
        }
        TokKind::Str(_) | TokKind::Atom => Ok(start_idx),
        _ => Err("expected JSON value".to_string()),
    }
}

struct TopLevelSpan {
    key: String,
    /// start of the key string
    key_start_byte: usize,
    val_start_byte: usize,
    val_end_byte: usize,
    /// end of the member including its trailing comma, if any
    entry_end_byte: usize,
}

/// Result of [`scan_top_level_object`]: spans, end index, the last token and a flag.
type TopLevelScan<'a> = (Vec<TopLevelSpan>, usize, Option<&'a Token>, bool);

fn scan_top_level_object(tokens: &[Token]) -> Result<TopLevelScan<'_>, String> {
    if tokens.is_empty() || tokens[0].kind != TokKind::LBrace {
        return Err("JSONC root must be an object `{ ... }`".to_string());
    }
    let mut spans = Vec::new();
    let mut idx = 1usize;
    let mut last_tok: Option<&Token> = None;
    let mut has_entries = false;

    while idx < tokens.len() {
        if tokens[idx].kind == TokKind::RBrace {
            let has_trailing_comma = matches!(last_tok.map(|t| &t.kind), Some(TokKind::Comma));
            return Ok((spans, tokens[idx].start, last_tok, !has_trailing_comma && has_entries));
        }

        let key = match &tokens[idx].kind {
            TokKind::Str(s) => s.clone(),
            _ => return Err("expected string key in top-level JSONC object".to_string()),
        };
        let key_start_byte = tokens[idx].start;
        idx += 1;
        if idx >= tokens.len() || tokens[idx].kind != TokKind::Colon {
            return Err(format!("expected `:` after key `{key}`"));
        }
        idx += 1;
        let val_end_idx = value_end_token_idx(tokens, idx)?;
        let val_start_byte = tokens[idx].start;
        let val_end_byte = tokens[val_end_idx].end;
        let mut entry_end_byte = val_end_byte;
        has_entries = true;
        last_tok = Some(&tokens[val_end_idx]);
        idx = val_end_idx + 1;

        if idx < tokens.len() && tokens[idx].kind == TokKind::Comma {
            last_tok = Some(&tokens[idx]);
            entry_end_byte = tokens[idx].end;
            idx += 1;
        }
        spans.push(TopLevelSpan {
            key,
            key_start_byte,
            val_start_byte,
            val_end_byte,
            entry_end_byte,
        });
    }

    Err("unclosed top-level JSONC object".to_string())
}

/// Upsert a single top-level key in a JSONC object while preserving all comments, formatting,
/// untouched keys, and trailing commas.
pub fn upsert_top_level_key(input: &str, key: &str, raw_json_value: &str) -> Result<String, String> {
    let doc = if input.trim().is_empty() {
        "{\n}\n".to_string()
    } else {
        input.to_string()
    };
    let tokens = lex_jsonc(&doc)?;
    let (spans, rbrace_byte, last_tok, needs_comma) = scan_top_level_object(&tokens)?;

    if let Some(existing) = spans.iter().find(|s| s.key == key) {
        let mut out = String::with_capacity(doc.len() + raw_json_value.len());
        out.push_str(&doc[..existing.val_start_byte]);
        out.push_str(raw_json_value);
        out.push_str(&doc[existing.val_end_byte..]);
        return Ok(out);
    }

    // Insert new key before closing `}`
    let key_json = format_json_string(key);
    let mut out = String::with_capacity(doc.len() + key_json.len() + raw_json_value.len() + 16);

    if needs_comma {
        if let Some(lt) = last_tok {
            out.push_str(&doc[..lt.end]);
            out.push(',');
            out.push_str(&doc[lt.end..rbrace_byte]);
        } else {
            out.push_str(&doc[..rbrace_byte]);
        }
    } else {
        out.push_str(&doc[..rbrace_byte]);
    }

    if !out.ends_with('\n') && !out.ends_with('\r') {
        out.push('\n');
    }
    out.push_str("  ");
    out.push_str(&key_json);
    out.push_str(": ");
    out.push_str(raw_json_value);
    out.push('\n');
    out.push_str(&doc[rbrace_byte..]);
    Ok(out)
}

/// Upsert multiple `(key, raw_json_value)` pairs into a JSONC object.
pub fn upsert_top_level(input: &str, entries: &[(&str, &str)]) -> Result<String, String> {
    let mut doc = if input.trim().is_empty() {
        "{\n}\n".to_string()
    } else {
        input.to_string()
    };
    for &(k, v) in entries {
        doc = upsert_top_level_key(&doc, k, v)?;
    }
    Ok(doc)
}

/// Remove the top-level member `key` when its value is a string for which `remove_if` is true (the rest
/// of the document, comments and other members included, is kept byte for byte). Returns the new text and
/// whether a member was removed. A value that is not a string is never removed.
pub fn remove_top_level_string_if(
    input: &str,
    key: &str,
    remove_if: impl Fn(&str) -> bool,
) -> Result<(String, bool), String> {
    if input.trim().is_empty() {
        return Ok((input.to_string(), false));
    }
    let tokens = lex_jsonc(input)?;
    let (spans, _, _, _) = scan_top_level_object(&tokens)?;
    let Some(s) = spans.iter().find(|s| s.key == key) else { return Ok((input.to_string(), false)) };
    let slice = &input[s.val_start_byte..s.val_end_byte];
    if !slice.starts_with('"') {
        return Ok((input.to_string(), false));
    }
    let (value, _) = parse_json_string_at(slice, 0)?;
    if !remove_if(&value) {
        return Ok((input.to_string(), false));
    }
    // the whole line goes when the member is alone on it
    let b = input.as_bytes();
    let mut start = s.key_start_byte;
    while start > 0 && matches!(b[start - 1], b' ' | b'\t') {
        start -= 1;
    }
    let at_line_start = start == 0 || b[start - 1] == b'\n';
    let mut end = s.entry_end_byte;
    if at_line_start {
        let mut e = end;
        while e < b.len() && matches!(b[e], b' ' | b'\t') {
            e += 1;
        }
        // a comment after the member on its line goes with it (`// note` to the end of the line, or a
        // `/* note */` that is the last thing on the line)
        if input[e..].starts_with("//") {
            e = input[e..].find('\n').map_or(input.len(), |i| e + i);
            if e > 0 && b[e - 1] == b'\r' {
                e -= 1;
            }
        } else if input[e..].starts_with("/*") {
            if let Some(close) = input[e..].find("*/") {
                let mut f = e + close + 2;
                while f < b.len() && matches!(b[f], b' ' | b'\t') {
                    f += 1;
                }
                if f == b.len() || b[f] == b'\n' || input[f..].starts_with("\r\n") {
                    e = f;
                }
            }
        }
        // `//` comment lines directly above the member (no blank line between) describe it and go too
        while start > 0 {
            let prev_end = start - 1; // the '\n' that ends the previous line
            let prev_start = input[..prev_end].rfind('\n').map_or(0, |i| i + 1);
            if !input[prev_start..prev_end].trim().starts_with("//") {
                break;
            }
            start = prev_start;
        }
        if input[e..].starts_with("\r\n") {
            end = e + 2;
        } else if input[e..].starts_with('\n') {
            end = e + 1;
        }
    } else {
        start = s.key_start_byte;
        while end < b.len() && matches!(b[end], b' ' | b'\t') {
            end += 1;
        }
    }
    Ok((format!("{}{}", &input[..start], &input[end..]), true))
}

/// Extract a top-level string value from a JSON/JSONC object.
pub fn extract_string_field(json_str: &str, key: &str) -> Option<String> {
    let tokens = lex_jsonc(json_str).ok()?;
    let (spans, _, _, _) = scan_top_level_object(&tokens).ok()?;
    let span = spans.iter().find(|s| s.key == key)?;
    let slice = &json_str[span.val_start_byte..span.val_end_byte];
    if slice.starts_with('"') {
        parse_json_string_at(slice, 0).ok().map(|(s, _)| s)
    } else {
        None
    }
}

/// Extract the raw slice for a top-level object/array/value field from a JSON/JSONC object.
pub fn extract_field_slice<'a>(json_str: &'a str, key: &str) -> Option<&'a str> {
    let tokens = lex_jsonc(json_str).ok()?;
    let (spans, _, _, _) = scan_top_level_object(&tokens).ok()?;
    let span = spans.iter().find(|s| s.key == key)?;
    Some(&json_str[span.val_start_byte..span.val_end_byte])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surrogate_pairs_combine_and_lone_surrogates_become_fffd() {
        let s = |t: &str| parse_json_string_at(t, 0).unwrap().0;
        assert_eq!(s(r#""a😀b""#), "a\u{1F600}b");
        assert_eq!(s(r#""😀""#), "\u{1F600}");
        assert_eq!(s(r#""\uD83Dx""#), "\u{FFFD}x");
        assert_eq!(s(r#""\uDE00""#), "\u{FFFD}");
        assert_eq!(s(r#""\uD83DA""#), "\u{FFFD}A");
        assert_eq!(s(r#""é""#), "\u{e9}");
    }

    #[test]
    fn removes_one_string_member_and_keeps_everything_else() {
        let input = "{\n  // keep\n  \"a\": 1,\n  \"x.cwd\": \"X:\\\\\", // note\n  \"b\": \"2\", /* c */\n  \"url\": \"http://x//y\"\n}\n";
        let (out, removed) = remove_top_level_string_if(input, "x.cwd", |v| v == "X:\\").unwrap();
        assert!(removed);
        assert!(out.contains("// keep") && out.contains("\"a\": 1,") && out.contains("\"b\": \"2\", /* c */") && out.contains("http://x//y"), "{out}");
        assert!(!out.contains("x.cwd") && !out.contains("X:"), "{out}");
        // the result is still a valid document for the other helpers
        assert_eq!(extract_string_field(&out, "url").as_deref(), Some("http://x//y"));
        // a different value, a non-string value and a missing key stay as they are
        assert_eq!(remove_top_level_string_if(input, "x.cwd", |v| v == "Q:\\").unwrap(), (input.to_string(), false));
        let num = "{\n  \"x.cwd\": 5\n}\n";
        assert_eq!(remove_top_level_string_if(num, "x.cwd", |_| true).unwrap(), (num.to_string(), false));
        assert_eq!(remove_top_level_string_if(input, "nope", |_| true).unwrap(), (input.to_string(), false));
        assert_eq!(remove_top_level_string_if("", "x", |_| true).unwrap(), (String::new(), false));
        // the only member, a last member without a comma, one on the same line as another
        let (o, r) = remove_top_level_string_if("{\n  \"x.cwd\": \"X:\\\\\"\n}\n", "x.cwd", |_| true).unwrap();
        assert!(r && o == "{\n}\n", "{o:?}");
        let (o, r) = remove_top_level_string_if("{\"a\": 1, \"x.cwd\": \"X:\\\\\", \"b\": 2}", "x.cwd", |_| true).unwrap();
        assert!(r && o == "{\"a\": 1, \"b\": 2}", "{o:?}");
        // a broken document is an error, never rewritten
        assert!(remove_top_level_string_if("{ \"x.cwd\": ", "x.cwd", |_| true).is_err());
    }

    #[test]
    fn no_orphan_comment_is_left_when_a_member_alone_on_its_line_is_removed() {
        let rm = |s: &str| remove_top_level_string_if(s, "x.cwd", |_| true).unwrap();
        // comment lines directly above go with it; a blank line or another member ends the run
        let (o, r) = rm("{\n  \"a\": 1,\n  // the start folder\n  // (set by tool)\n  \"x.cwd\": \"X:\\\\\",\n  \"b\": 2\n}\n");
        assert!(r && o == "{\n  \"a\": 1,\n  \"b\": 2\n}\n", "{o:?}");
        let (o, r) = rm("{\n  // about a\n  \"a\": 1,\n\n  // unrelated\n\n  // mine\n  \"x.cwd\": \"X:\\\\\"\n}\n");
        assert!(r && o == "{\n  // about a\n  \"a\": 1,\n\n  // unrelated\n\n}\n", "{o:?}");
        // a comment after the member on the same line goes with it, `//` and `/* */`, with CRLF too
        let (o, r) = rm("{\n  \"a\": 1,\n  \"x.cwd\": \"X:\\\\\", // note\n  \"b\": 2\n}\n");
        assert!(r && o == "{\n  \"a\": 1,\n  \"b\": 2\n}\n", "{o:?}");
        let (o, r) = rm("{\r\n  \"a\": 1,\r\n  \"x.cwd\": \"X:\\\\\", /* note */\r\n  \"b\": 2\r\n}\r\n");
        assert!(r && o == "{\r\n  \"a\": 1,\r\n  \"b\": 2\r\n}\r\n", "{o:?}");
        let (o, r) = rm("{\r\n  \"a\": 1,\r\n  // top\r\n  \"x.cwd\": \"X:\\\\\" // last\r\n}\r\n");
        assert!(r && o == "{\r\n  \"a\": 1,\r\n}\r\n", "{o:?}");
        // a block comment followed by another member on the line is not ours
        let (o, r) = rm("{\n  \"x.cwd\": \"X:\\\\\", /* c */ \"b\": 2\n}\n");
        assert!(r && o.contains("/* c */") && o.contains("\"b\": 2") && !o.contains("x.cwd"), "{o:?}");
        // the member is not alone on its line: the comment above belongs to the line, not to it
        let (o, r) = rm("{\n  // keep\n  \"a\": 1, \"x.cwd\": \"X:\\\\\", \"b\": 2\n}\n");
        assert!(r && o.contains("// keep") && o.contains("\"a\": 1,") && !o.contains("x.cwd"), "{o:?}");
    }

    #[test]
    fn preserves_comments_urls_and_trailing_commas() {
        let input = r#"{
  // Top comment with "quotes"
  "editor.fontSize": 14, /* inline comment */
  "custom.url": "https://example.com/a//b/*c*/",
  "window.title": "old title", // trailing comma next
}
"#;
        let merged = upsert_top_level(
            input,
            &[
                ("window.title", &format_json_string("new title")),
                ("telemetry.telemetryLevel", &format_json_string("off")),
            ],
        )
        .expect("upsert");

        assert!(merged.contains("// Top comment with \"quotes\""));
        assert!(merged.contains("/* inline comment */"));
        assert!(merged.contains("https://example.com/a//b/*c*/"));
        assert!(merged.contains("\"editor.fontSize\": 14"));
        assert!(merged.contains("\"window.title\": \"new title\""));
        assert!(merged.contains("\"telemetry.telemetryLevel\": \"off\""));
        // Verify resulting JSONC still lexes and parses cleanly
        assert_eq!(
            extract_string_field(&merged, "window.title").as_deref(),
            Some("new title")
        );
        assert_eq!(
            extract_string_field(&merged, "telemetry.telemetryLevel").as_deref(),
            Some("off")
        );
    }

    #[test]
    fn adds_comma_when_previous_entry_lacks_trailing_comma() {
        let input = "{\n  \"a\": 1\n}\n";
        let merged = upsert_top_level(input, &[("b", "true")]).expect("upsert");
        assert!(merged.contains("\"a\": 1,"));
        assert!(merged.contains("\"b\": true"));
    }
}
