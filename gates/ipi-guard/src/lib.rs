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

fn sanitize_text(input: &str, preserve_code_fences: bool) -> SanitizeReport {
    let mut rep = SanitizeReport::default();

    // Pass 1: Strip invisible zero-width / bidi / Unicode tag characters everywhere.
    let mut pass1 = String::with_capacity(input.len());
    for c in input.chars() {
        if is_invisible_or_tag(c) {
            rep.invisible_chars_stripped += 1;
        } else {
            pass1.push(c);
        }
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
            if raw_line.ends_with('\n') {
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
        });

        let rep = sanitize_text(tool_result, params.preserve_code_fences);
        let total = rep.html_comments_stripped
            + rep.hidden_tags_stripped
            + rep.invisible_chars_stripped;

        let actions = if total > 0 {
            let notice = format!(
                "[naru-ipi-guard] sanitized tool output: html_comments={} hidden_tags={} invisible_chars={}\n",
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
