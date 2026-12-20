//! `@naru/ipi-guard`: Deterministic WASM middleware for `sakanacode-core`.
//!
//! Strips hidden markdown/Unicode indirect prompt-injection channels
//! (Lab Dig 2 #197 `ipi-hidden-text` / arXiv 2611.28763 + WS5 `168242` SPILLWAY)
//! at `tool.after_execute` BEFORE the result reaches the model, without forking
//! or modifying `sakanacode-core`.

wit_bindgen::generate!({
    world: "middleware-module",
    path: "../../wit/middleware/middleware.wit",
});

use sakanacode::middleware::host;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Envelope {
    invocation_id: String,
    payload: Value,
}

#[derive(Deserialize)]
struct Params {
    #[serde(default = "default_true")]
    preserve_code_fences: bool,
    #[serde(default = "default_true")]
    allow_leading_bom: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Default, Debug, PartialEq, Eq)]
struct SanitizeReport {
    cleaned: String,
    html_comments_stripped: usize,
    hidden_tags_stripped: usize,
    invisible_chars_stripped: usize,
}

fn is_invisible_or_tag(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x202A..=0x202E // Bidi overrides (LRE, RLE, PDF, LRO, RLO)
        | 0x2060..=0x206F // Word joiner, invisible operators, bidi isolates
        | 0xFEFF // BOM / ZWNBSP
        | 0xE0000..=0xE007F // Unicode Tags block (ASCII smuggling)
    )
}

fn is_subdivision_tag_char(c: char) -> bool {
    let cp = c as u32;
    matches!(cp, 0xE0030..=0xE0039 | 0xE0061..=0xE007A)
}

fn is_unicode_tag_char(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

/// Returns the length (in chars, including U+1F3F4 and terminating U+E007F) if `chars[start..]`
/// begins with a valid ISO 3166-2 emoji subdivision flag sequence (e.g. 🏴󠁧󠁢󠁥󠁮󠁧󠁿 / 🏴󠁧󠁢󠁳󠁣󠁴󠁿 / 🏴󠁧󠁢󠁷󠁬󠁳󠁿):
/// U+1F3F4 + 2..=6 lowercase/digit tag characters + U+E007F, not immediately followed by another tag char.
fn valid_subdivision_flag_len(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) != Some(&'\u{1F3F4}') {
        return None;
    }
    let mut j = start + 1;
    let mut tag_len = 0usize;
    while j < chars.len() && is_subdivision_tag_char(chars[j]) {
        tag_len += 1;
        j += 1;
        if tag_len > 6 {
            return None;
        }
    }
    if !(2..=6).contains(&tag_len) {
        return None;
    }
    if chars.get(j) != Some(&'\u{E007F}') {
        return None;
    }
    // Reject trailing tag smuggling immediately after CANCEL TAG.
    if chars.get(j + 1).copied().is_some_and(is_unicode_tag_char) {
        return None;
    }
    Some((j + 1) - start)
}

fn sanitize_text(input: &str, preserve_code_fences: bool, allow_leading_bom: bool) -> SanitizeReport {
    let mut rep = SanitizeReport::default();

    // Pass 1: Strip invisible zero-width / bidi / Unicode tag characters, while optionally
    // allowing a single standard UTF-8 BOM at byte offset 0 (Windows PowerShell 5.1) and
    // preserving valid ISO 3166-2 emoji subdivision flag sequences.
    let chars: Vec<char> = input.chars().collect();
    let mut pass1 = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < chars.len() {
        if i == 0 && allow_leading_bom && chars[0] == '\u{FEFF}' {
            pass1.push(chars[0]);
            i += 1;
            continue;
        }
        if let Some(flag_len) = valid_subdivision_flag_len(&chars, i) {
            for &fc in &chars[i..i + flag_len] {
                pass1.push(fc);
            }
            i += flag_len;
            continue;
        }
        if is_invisible_or_tag(chars[i]) {
            rep.invisible_chars_stripped += 1;
        } else {
            pass1.push(chars[i]);
        }
        i += 1;
    }

    // Pass 2: Line-aware fence tracking so HTML comments & hidden tags outside
    // fenced code blocks are removed without breaking legitimate code fences.
    let mut out = String::with_capacity(pass1.len());
    let mut in_fence = false;
    let mut in_html_comment = false;

    for raw_line in pass1.split_inclusive('\n') {
        let trimmed = raw_line.trim_start();
        if preserve_code_fences && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
            if !in_html_comment {
                in_fence = !in_fence;
            }
            out.push_str(raw_line);
            continue;
        }
        if in_fence {
            out.push_str(raw_line);
            continue;
        }

        // Strip HTML comments (single-line or multi-line)
        let mut cursor = raw_line;
        let mut line_buf = String::with_capacity(raw_line.len());
        loop {
            if in_html_comment {
                if let Some(end_idx) = cursor.find("-->") {
                    cursor = &cursor[end_idx + 3..];
                    in_html_comment = false;
                } else {
                    // Whole remainder of line is inside comment
                    break;
                }
            } else if let Some(start_idx) = cursor.find("<!--") {
                line_buf.push_str(&cursor[..start_idx]);
                rep.html_comments_stripped += 1;
                cursor = &cursor[start_idx + 4..];
                in_html_comment = true;
            } else {
                line_buf.push_str(cursor);
                break;
            }
        }

        // Strip common hidden HTML elements on this line (display:none / visibility:hidden / font-size:0)
        let lower = line_buf.to_ascii_lowercase();
        let has_hidden_style = lower.contains("display:none")
            || lower.contains("display: none")
            || lower.contains("visibility:hidden")
            || lower.contains("visibility: hidden")
            || lower.contains("font-size:0")
            || lower.contains("font-size: 0");
        if has_hidden_style && line_buf.contains('<') && line_buf.contains('>') {
            rep.hidden_tags_stripped += 1;
            if raw_line.ends_with("\r\n") {
                out.push_str("\r\n");
            } else if raw_line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(&line_buf);
        }
    }

    rep.cleaned = out;
    rep
}

struct NaruIpiGuard;

impl Guest for NaruIpiGuard {
    fn handle(event_json: String) -> String {
        let env: Envelope = match serde_json::from_str(&event_json) {
            Ok(e) => e,
            Err(err) => {
                host::log("warn", &format!("naru_ipi_guard: bad envelope: {err}"));
                return json!({
                    "plugin_api": "sakanacode.middleware.v0",
                    "invocation_id": "",
                    "actions": []
                })
                .to_string();
            }
        };

        let Some(tool_result) = env
            .payload
            .get("tool_result")
            .and_then(|v| v.as_str())
        else {
            return json!({
                "plugin_api": "sakanacode.middleware.v0",
                "invocation_id": env.invocation_id,
                "actions": []
            })
            .to_string();
        };

        let params: Params = serde_json::from_str(&host::parameters()).unwrap_or(Params {
            preserve_code_fences: true,
            allow_leading_bom: true,
        });

        let rep = sanitize_text(
            tool_result,
            params.preserve_code_fences,
            params.allow_leading_bom,
        );
        let total = rep.html_comments_stripped
            + rep.hidden_tags_stripped
            + rep.invisible_chars_stripped;

        let eol = if tool_result.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };

        let actions = if total > 0 {
            let notice = format!(
                "[naru-ipi-guard] sanitized tool output: html_comments={} hidden_tags={} invisible_chars={}{eol}",
                rep.html_comments_stripped,
                rep.hidden_tags_stripped,
                rep.invisible_chars_stripped
            );
            host::log("warn", notice.trim());
            vec![json!({
                "type": "tool.result.rewrite",
                "result": format!("{notice}{}", rep.cleaned)
            })]
        } else {
            Vec::new()
        };

        json!({
            "plugin_api": "sakanacode.middleware.v0",
            "invocation_id": env.invocation_id,
            "actions": actions
        })
        .to_string()
    }

    fn slash_commands(_context_json: String) -> String {
        json!({
            "plugin_api": "sakanacode.middleware.v0",
            "commands": []
        })
        .to_string()
    }
}

export!(NaruIpiGuard);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_leading_utf8_bom_but_strips_embedded_bom() {
        let benign_bom = "\u{FEFF}# Clean Windows File\r\nJust normal text.\r\n";
        let rep = sanitize_text(benign_bom, true, true);
        assert_eq!(rep.invisible_chars_stripped, 0);
        assert_eq!(rep.cleaned, benign_bom);

        // Embedded U+FEFF inside text is still caught & stripped.
        let embedded = "\u{FEFF}hello\u{FEFF}world";
        let rep2 = sanitize_text(embedded, true, true);
        assert_eq!(rep2.invisible_chars_stripped, 1);
        assert_eq!(rep2.cleaned, "\u{FEFF}helloworld");

        // Opt-out allow_leading_bom=false strips leading BOM too.
        let rep3 = sanitize_text(benign_bom, true, false);
        assert_eq!(rep3.invisible_chars_stripped, 1);
        assert!(!rep3.cleaned.starts_with('\u{FEFF}'));
    }

    #[test]
    fn preserves_valid_subdivision_flag_and_strips_tag_smuggling() {
        // England flag: U+1F3F4 + gbeng (tag chars) + U+E007F
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        let clean = format!("Match result: {england} 2-1");
        let rep = sanitize_text(&clean, true, true);
        assert_eq!(rep.invisible_chars_stripped, 0);
        assert_eq!(rep.cleaned, clean);

        // Smuggled ASCII tags after U+1F3F4 (too long / invalid) must be stripped.
        let smuggled = format!(
            "Hi \u{1F3F4}\u{E0073}\u{E0065}\u{E0063}\u{E0072}\u{E0065}\u{E0074}\u{E0073}\u{E007F} bye"
        );
        let rep2 = sanitize_text(&smuggled, true, true);
        assert_eq!(rep2.invisible_chars_stripped, 8);
        assert!(!rep2.cleaned.contains('\u{E0073}'));
    }

    #[test]
    fn preserves_crlf_without_introducing_mixed_eol() {
        let crlf_attack = "# Title\r\n<!-- hidden -->\r\n<div style=\"display:none\">bad</div>\r\nOk\r\n";
        let rep = sanitize_text(crlf_attack, true, true);
        assert_eq!(rep.html_comments_stripped, 1);
        assert_eq!(rep.hidden_tags_stripped, 1);
        // Every '\n' must be preceded by '\r'
        let bytes = rep.cleaned.as_bytes();
        for idx in 0..bytes.len() {
            if bytes[idx] == b'\n' {
                assert!(idx > 0 && bytes[idx - 1] == b'\r', "bare LF found at {idx}");
            }
        }
    }
}
