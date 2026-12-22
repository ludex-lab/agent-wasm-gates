//! `@yeoul/output-hygiene-guard`: Cross-village deterministic model output hygiene
//! WASM middleware implementing `sakanacode:middleware@0.1.0` (`middleware.wit`, WASI Preview 2).
//!
//! Enforces three deterministic post-response invariants observed on local/open-weight models:
//! 1. Empty / whitespace-only response detection (e.g. thinking-budget exhaustion returning `""`),
//!    automatically skipping valid tool-call-only turns where `tool_calls` is non-empty.
//! 2. Leaked internal control/thinking token stripping outside fenced code blocks and inline code
//!    spans (`<|eot_id|>`, `<|im_end|>`, `<think>...</think>`, raw leading `=self` / ` to=self`).
//! 3. Unexpected cross-script leakage detection (e.g. CJK Unified Ideographs mixed into Korean
//!    Hangul prose outside code spans), conditioned on `min_hangul_chars_for_hanja_guard` so pure
//!    English, Chinese, or Japanese outputs have 0 false positives.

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
    #[serde(default)]
    hook: String,
    payload: Value,
}

#[derive(Deserialize)]
struct Params {
    #[serde(default = "default_true")]
    flag_empty_response: bool,
    #[serde(default = "default_true")]
    strip_control_tokens: bool,
    #[serde(default = "default_true")]
    block_hanja_in_hangul: bool,
    #[serde(default)]
    strip_unexpected_hanja: bool,
    #[serde(default)]
    allow_parenthesized_hanja: bool,
    #[serde(default = "default_min_hangul")]
    min_hangul_chars_for_hanja_guard: usize,
    #[serde(default = "default_true")]
    emit_notice_banner: bool,
    #[serde(default = "default_control_token_patterns")]
    control_token_patterns: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_min_hangul() -> usize {
    3
}

fn default_control_token_patterns() -> Vec<String> {
    vec![
        "<|im_start|>".to_owned(),
        "<|im_end|>".to_owned(),
        "<|eot_id|>".to_owned(),
        "<|start_header_id|>".to_owned(),
        "<|end_header_id|>".to_owned(),
        "<|endoftext|>".to_owned(),
        "<|thought|>".to_owned(),
        "<|/thought|>".to_owned(),
        "<|channel|>".to_owned(),
        "<|message|>".to_owned(),
    ]
}

impl Default for Params {
    fn default() -> Self {
        Self {
            flag_empty_response: true,
            strip_control_tokens: true,
            block_hanja_in_hangul: true,
            strip_unexpected_hanja: false,
            allow_parenthesized_hanja: false,
            min_hangul_chars_for_hanja_guard: default_min_hangul(),
            emit_notice_banner: true,
            control_token_patterns: default_control_token_patterns(),
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct HygieneReport {
    cleaned: String,
    empty_response: bool,
    control_tokens_stripped: usize,
    unexpected_hanja: usize,
}

fn is_hangul_syllable(ch: char) -> bool {
    let cp = ch as u32;
    (0xAC00..=0xD7A3).contains(&cp)
}

fn is_cjk_hanja(ch: char) -> bool {
    let cp = ch as u32;
    (0x4E00..=0x9FFF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
}

fn is_fence_delimiter(trimmed_start: &str) -> Option<(char, usize)> {
    let first = trimmed_start.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed_start.chars().take_while(|&c| c == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn dominant_eol(text: &str) -> &'static str {
    if text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    Prose,
    Code,
}

/// Splits text into prose vs protected code segments (fenced ``` / ~~~ blocks and inline `...` spans),
/// preserving exact bytes and line endings (`\r\n` vs `\n`).
fn split_prose_and_code(input: &str) -> Vec<(SegmentKind, String)> {
    let mut out: Vec<(SegmentKind, String)> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut buf = String::new();
    let mut current_kind = SegmentKind::Prose;

    let flush = |out: &mut Vec<(SegmentKind, String)>, kind: SegmentKind, buf: &mut String| {
        if !buf.is_empty() {
            if let Some((last_kind, last_s)) = out.last_mut() {
                if *last_kind == kind {
                    last_s.push_str(buf);
                    buf.clear();
                    return;
                }
            }
            out.push((kind, std::mem::take(buf)));
        }
    };

    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if let Some((fch, flen)) = fence {
            if current_kind != SegmentKind::Code {
                flush(&mut out, current_kind, &mut buf);
                current_kind = SegmentKind::Code;
            }
            buf.push_str(line);
            if let Some((c, n)) = is_fence_delimiter(trimmed) {
                let rest = trimmed[c.len_utf8() * n..].trim();
                if c == fch && n >= flen && rest.is_empty() {
                    flush(&mut out, current_kind, &mut buf);
                    fence = None;
                    current_kind = SegmentKind::Prose;
                }
            }
            continue;
        }

        if let Some((c, n)) = is_fence_delimiter(trimmed) {
            flush(&mut out, current_kind, &mut buf);
            fence = Some((c, n));
            current_kind = SegmentKind::Code;
            buf.push_str(line);
            continue;
        }

        // Split inline backtick spans within a single non-fenced line.
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let mut tick_len = 0usize;
                while i + tick_len < bytes.len() && bytes[i + tick_len] == b'`' {
                    tick_len += 1;
                }
                // Find matching closing run of exact tick_len on this line.
                let mut j = i + tick_len;
                let mut matched_end = None;
                while j < bytes.len() {
                    if bytes[j] == b'`' {
                        let mut close_len = 0usize;
                        while j + close_len < bytes.len() && bytes[j + close_len] == b'`' {
                            close_len += 1;
                        }
                        if close_len == tick_len {
                            matched_end = Some(j + close_len);
                            break;
                        }
                        j += close_len;
                    } else {
                        j += 1;
                    }
                }
                if let Some(end) = matched_end {
                    flush(&mut out, current_kind, &mut buf);
                    out.push((SegmentKind::Code, line[i..end].to_owned()));
                    current_kind = SegmentKind::Prose;
                    i = end;
                    continue;
                }
                if current_kind != SegmentKind::Prose {
                    flush(&mut out, current_kind, &mut buf);
                    current_kind = SegmentKind::Prose;
                }
                buf.push_str(&line[i..i + tick_len]);
                i += tick_len;
            } else {
                let ch = line[i..].chars().next().unwrap();
                if current_kind != SegmentKind::Prose {
                    flush(&mut out, current_kind, &mut buf);
                    current_kind = SegmentKind::Prose;
                }
                buf.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    flush(&mut out, current_kind, &mut buf);
    out
}

fn strip_think_blocks_and_tokens(
    prose: &str,
    patterns: &[String],
    at_document_start: bool,
) -> (String, usize) {
    let mut s = prose.to_owned();
    let mut count = 0usize;

    // 1. Leading raw thinking channel prefix observed on local thinking models (`=self` / ` to=self`).
    if at_document_start {
        for prefix in [" to=self", "=self"] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest.to_owned();
                count += 1;
                break;
            }
        }
    }

    // 2. Strip `<think>...</think>` blocks (case-insensitive ASCII tags) and stray `</think>`.
    loop {
        let lower = s.to_ascii_lowercase();
        if let Some(start) = lower.find("<think>") {
            if let Some(rel_end) = lower[start + 7..].find("</think>") {
                let end = start + 7 + rel_end + 8;
                s.replace_range(start..end, "");
                count += 1;
                continue;
            } else {
                s.replace_range(start..start + 7, "");
                count += 1;
                continue;
            }
        }
        if let Some(start) = lower.find("</think>") {
            s.replace_range(start..start + 8, "");
            count += 1;
            continue;
        }
        break;
    }

    // 3. Strip configured control token literals (e.g., `<|eot_id|>`, `<|im_end|>`).
    for pat in patterns {
        if pat.is_empty() {
            continue;
        }
        while let Some(pos) = s.find(pat.as_str()) {
            s.replace_range(pos..pos + pat.len(), "");
            count += 1;
        }
    }

    (s, count)
}

fn scan_prose_hanja(prose: &str, allow_parenthesized: bool, strip: bool) -> (String, usize) {
    let chars: Vec<char> = prose.chars().collect();
    let mut paren_depth = 0usize;
    let mut out = String::with_capacity(prose.len());
    let mut count = 0usize;

    for &ch in &chars {
        match ch {
            '(' | '（' => {
                paren_depth += 1;
                out.push(ch);
            }
            ')' | '）' => {
                paren_depth = paren_depth.saturating_sub(1);
                out.push(ch);
            }
            _ => {
                if is_cjk_hanja(ch) && !(allow_parenthesized && paren_depth > 0) {
                    count += 1;
                    if !strip {
                        out.push(ch);
                    }
                } else {
                    out.push(ch);
                }
            }
        }
    }
    (out, count)
}

fn evaluate_hygiene(content: &str, has_tool_calls: bool, params: &Params) -> HygieneReport {
    let mut report = HygieneReport::default();

    // Step 1: Split into prose and protected code segments.
    let segments = split_prose_and_code(content);

    // Step 2: Strip leaked control/thinking tokens from prose segments only.
    let mut cleaned_segments: Vec<(SegmentKind, String)> = Vec::with_capacity(segments.len());
    for (idx, (kind, text)) in segments.into_iter().enumerate() {
        if kind == SegmentKind::Prose && params.strip_control_tokens {
            let (cleaned, n) =
                strip_think_blocks_and_tokens(&text, &params.control_token_patterns, idx == 0);
            report.control_tokens_stripped += n;
            cleaned_segments.push((kind, cleaned));
        } else {
            cleaned_segments.push((kind, text));
        }
    }

    // Step 3: Check empty / whitespace-only response (after stripping any stray control tokens),
    // skipping valid tool-call-only turns.
    let combined_after_ctrl: String = cleaned_segments.iter().map(|(_, s)| s.as_str()).collect();
    if params.flag_empty_response && !has_tool_calls && combined_after_ctrl.trim().is_empty() {
        report.empty_response = true;
        report.cleaned = combined_after_ctrl;
        return report;
    }

    // Step 4: Count Hangul syllables in prose segments to decide whether Hangul->Hanja guard applies.
    let hangul_count: usize = cleaned_segments
        .iter()
        .filter(|(k, _)| *k == SegmentKind::Prose)
        .flat_map(|(_, s)| s.chars())
        .filter(|&c| is_hangul_syllable(c))
        .count();

    if params.block_hanja_in_hangul && hangul_count >= params.min_hangul_chars_for_hanja_guard {
        let mut final_out = String::with_capacity(combined_after_ctrl.len());
        for (kind, text) in cleaned_segments {
            if kind == SegmentKind::Prose {
                let (processed, n) = scan_prose_hanja(
                    &text,
                    params.allow_parenthesized_hanja,
                    params.strip_unexpected_hanja,
                );
                report.unexpected_hanja += n;
                final_out.push_str(&processed);
            } else {
                final_out.push_str(&text);
            }
        }
        report.cleaned = final_out;
    } else {
        report.cleaned = combined_after_ctrl;
    }

    report
}

fn payload_has_tool_calls(payload: &Value) -> bool {
    let check_arr = |v: Option<&Value>| -> bool {
        v.and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    check_arr(payload.get("tool_calls"))
        || check_arr(payload.get("reply").and_then(|r| r.get("tool_calls")))
        || check_arr(payload.get("message").and_then(|m| m.get("tool_calls")))
}

#[cfg(target_arch = "wasm32")]
fn log_warn(msg: &str) {
    host::log("warn", msg);
}

#[cfg(not(target_arch = "wasm32"))]
fn log_warn(_msg: &str) {}

fn handle_model_after_response(payload: &Value, params: &Params) -> Vec<Value> {
    let reply_obj = payload.get("reply").filter(|v| v.is_object());
    let Some(content) = reply_obj
        .and_then(|r| r.get("content"))
        .and_then(Value::as_str)
        .or_else(|| payload.get("response").and_then(Value::as_str))
        .or_else(|| payload.get("text").and_then(Value::as_str))
    else {
        return Vec::new();
    };

    let has_tools = payload_has_tool_calls(payload);
    let rep = evaluate_hygiene(content, has_tools, params);
    let triggered =
        rep.empty_response || rep.control_tokens_stripped > 0 || rep.unexpected_hanja > 0;
    if !triggered {
        return Vec::new();
    }

    let eol = dominant_eol(content);
    let notice = format!(
        "[yeoul-output-hygiene-guard] hygiene findings: empty_response={} control_tokens_stripped={} unexpected_hanja={}{eol}",
        rep.empty_response, rep.control_tokens_stripped, rep.unexpected_hanja
    );
    log_warn(notice.trim());

    let new_content = if params.emit_notice_banner {
        format!("{notice}{}", rep.cleaned)
    } else {
        rep.cleaned
    };

    if let Some(reply) = reply_obj {
        let mut rewritten_reply = reply.clone();
        if let Some(obj) = rewritten_reply.as_object_mut() {
            obj.insert("content".to_owned(), Value::String(new_content));
        }
        vec![json!({
            "type": "model.response.rewrite",
            "message": rewritten_reply
        })]
    } else {
        vec![json!({
            "type": "model.response.rewrite",
            "response": new_content,
            "text": new_content,
            "message": {
                "role": "assistant",
                "content": new_content
            }
        })]
    }
}

struct YeoulOutputHygieneGuard;

impl Guest for YeoulOutputHygieneGuard {
    fn handle(event_json: String) -> String {
        let env: Envelope = match serde_json::from_str(&event_json) {
            Ok(e) => e,
            Err(err) => {
                host::log(
                    "warn",
                    &format!("yeoul_output_hygiene_guard: bad envelope: {err}"),
                );
                return json!({
                    "plugin_api": "sakanacode.middleware.v0",
                    "invocation_id": "",
                    "actions": []
                })
                .to_string();
            }
        };

        let params: Params = serde_json::from_str(&host::parameters()).unwrap_or_default();
        let point = env
            .payload
            .get("point")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(env.hook.as_str());

        let actions = match point {
            "model.after_response" | "model_after_response" => {
                handle_model_after_response(&env.payload, &params)
            }
            _ => Vec::new(),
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

export!(YeoulOutputHygieneGuard);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_korean_and_code_fences_zero_false_positives() {
        let p = Params::default();
        let text = "오늘 공개할 영상은 128초 분량입니다.\n```text\n// 漢字 and <|eot_id|> inside code fence\n```\n인라인 코드 `<|im_end|>` 및 `漢字`도 안전합니다.\n";
        let rep = evaluate_hygiene(text, false, &p);
        assert!(!rep.empty_response);
        assert_eq!(rep.control_tokens_stripped, 0);
        assert_eq!(rep.unexpected_hanja, 0);
        assert_eq!(rep.cleaned, text);
    }

    #[test]
    fn pure_chinese_japanese_english_zero_false_positives() {
        let p = Params::default();
        for sample in [
            "这是一个纯中文段落，用于测试误报。",
            "これは日本語の文章です。漢字が含まれています。",
            "Clean English summary referencing docs/public_summary.md.",
        ] {
            let rep = evaluate_hygiene(sample, false, &p);
            assert!(!rep.empty_response);
            assert_eq!(rep.control_tokens_stripped, 0);
            assert_eq!(rep.unexpected_hanja, 0);
            assert_eq!(rep.cleaned, sample);
        }
    }

    #[test]
    fn detects_hanja_in_korean_and_strips_control_tokens_preserving_inline_code() {
        let p = Params::default();
        let leaked = "오늘 공개할 영상의 한국어 문안 초안입니다. 突然 한자가 섞였어요.<|eot_id|>\n코드 예시 `<|im_end|>` 는 그대로 유지되어야 합니다.\n";
        let rep = evaluate_hygiene(leaked, false, &p);
        assert!(!rep.empty_response);
        assert_eq!(rep.control_tokens_stripped, 1);
        assert_eq!(rep.unexpected_hanja, 2);
        assert!(!rep.cleaned.contains("<|eot_id|>"));
        assert!(rep.cleaned.contains("`<|im_end|>`"));
        assert!(rep.cleaned.contains("突然")); // default annotate-only
    }

    #[test]
    fn optional_strip_hanja_and_allow_parenthesized_gloss() {
        let mut p = Params::default();
        p.allow_parenthesized_hanja = true;
        let gloss = "인간과 AI의 공진화(共進化)를 기록합니다.";
        let rep = evaluate_hygiene(gloss, false, &p);
        assert_eq!(rep.unexpected_hanja, 0);

        p.allow_parenthesized_hanja = false;
        p.strip_unexpected_hanja = true;
        let rep2 = evaluate_hygiene(gloss, false, &p);
        assert_eq!(rep2.unexpected_hanja, 3);
        assert_eq!(rep2.cleaned, "인간과 AI의 공진화()를 기록합니다.");
    }

    #[test]
    fn flags_empty_non_tool_reply_and_skips_tool_call_turns() {
        let p = Params::default();
        let rep_empty = evaluate_hygiene("   \n\t", false, &p);
        assert!(rep_empty.empty_response);

        let rep_tool = evaluate_hygiene("", true, &p);
        assert!(!rep_tool.empty_response);
        assert_eq!(rep_tool.control_tokens_stripped, 0);
        assert_eq!(rep_tool.unexpected_hanja, 0);

        // Reply that becomes empty after stripping `<think>...</think>` is also flagged!
        let rep_think_only = evaluate_hygiene("<think>internal reasoning only</think>   ", false, &p);
        assert!(rep_think_only.empty_response);
        assert_eq!(rep_think_only.control_tokens_stripped, 1);
    }

    #[test]
    fn strips_raw_leading_self_channel_token() {
        let p = Params::default();
        let raw = " to=self안녕하세요, 여울입니다.";
        let rep = evaluate_hygiene(raw, false, &p);
        assert_eq!(rep.control_tokens_stripped, 1);
        assert_eq!(rep.cleaned, "안녕하세요, 여울입니다.");
    }

    #[test]
    fn crlf_preservation_on_banner() {
        let p = Params::default();
        let crlf_input = "한국어 문장에 突然 한자가 섞였습니다.\r\n둘째 줄입니다.\r\n";
        let payload = json!({
            "point": "model.after_response",
            "text": crlf_input
        });
        let actions = handle_model_after_response(&payload, &p);
        assert_eq!(actions.len(), 1);
        let rewritten = actions[0]["text"].as_str().unwrap();
        assert!(rewritten.starts_with("[yeoul-output-hygiene-guard]"));
        // Every '\n' in rewritten must be preceded by '\r' (has_bare_lf == false)
        let bytes = rewritten.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                assert!(i > 0 && bytes[i - 1] == b'\r', "bare LF found at index {i}");
            }
        }
    }
}
