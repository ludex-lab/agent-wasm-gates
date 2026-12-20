//! `@yeoul/boundary-guard`: Cross-village privacy & outward-boundary WASM middleware
//! implementing `sakanacode:middleware@0.1.0` (`middleware.wit`, WASI Preview 2).
//!
//! Enforces two deterministic safety boundaries without forking the host runtime:
//! 1. `tool.before_execute`: Denies tool calls whose path or shell arguments reference
//!    private/restricted path segments across both POSIX (`/`) and Windows (`\`) paths.
//! 2. `model.after_response` (and opt-in `tool.after_execute`): Redacts leaked internal
//!    identifiers and host filesystem / conversation URIs before content leaves the
//!    runtime, with 0 modification on benign outward text.
//!
//! All rules are parameterized in `manifest.toml` `[parameters]` (and overridable at
//! runtime via `--params-override`), so every host can share the exact bit-identical
//! `.wasm` binary with environment-specific local overlays.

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
    redact_model_responses: bool,
    #[serde(default)]
    redact_tool_outputs: bool,
    #[serde(default = "default_true")]
    emit_notice_banner: bool,
    #[serde(default = "default_public_alias")]
    public_alias: String,
    #[serde(default)]
    denied_path_segments: Vec<String>,
    #[serde(default)]
    forbidden_identity_tokens: Vec<String>,
    #[serde(default)]
    forbidden_path_prefixes: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_public_alias() -> String {
    "[REDACTED_INTERNAL_ID]".to_owned()
}

impl Default for Params {
    fn default() -> Self {
        Self {
            redact_model_responses: true,
            redact_tool_outputs: false,
            emit_notice_banner: true,
            public_alias: default_public_alias(),
            denied_path_segments: Vec::new(),
            forbidden_identity_tokens: Vec::new(),
            forbidden_path_prefixes: Vec::new(),
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct RedactReport {
    cleaned: String,
    identity_tokens_redacted: usize,
    host_paths_redacted: usize,
}

fn normalize_path_like(s: &str) -> String {
    let mut out = s.replace('\\', "/").to_ascii_lowercase();
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    out
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                collect_strings(val, out);
            }
        }
        _ => {}
    }
}

fn find_denied_path_match(tool_input_raw: &str, patterns: &[String]) -> Option<String> {
    if patterns.is_empty() {
        return None;
    }
    let normalized_patterns: Vec<(String, String)> = patterns
        .iter()
        .filter(|p| !p.trim().is_empty())
        .map(|p| (p.clone(), normalize_path_like(p)))
        .collect();

    let mut candidates = Vec::new();
    match serde_json::from_str::<Value>(tool_input_raw) {
        Ok(v) => collect_strings(&v, &mut candidates),
        Err(_) => candidates.push(tool_input_raw.to_owned()),
    }

    for raw in &candidates {
        let mut tokens: Vec<&str> = Vec::new();
        tokens.push(raw.as_str());
        for part in raw.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ';' | '|' | '&' | '(' | ')')
        }) {
            if !part.is_empty() {
                tokens.push(part);
            }
        }

        for tok in tokens {
            let norm = normalize_path_like(tok);
            let rooted = if norm.starts_with('/') {
                norm.clone()
            } else {
                format!("/{norm}")
            };
            for (orig_pat, norm_pat) in &normalized_patterns {
                if rooted.contains(norm_pat) || norm.contains(norm_pat) {
                    return Some(orig_pat.clone());
                }
            }
        }
    }
    None
}

fn is_ascii_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_path_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';' | '<'
        )
}

fn chars_match_case_insensitive(hay: &[char], pos: usize, needle: &[char]) -> bool {
    if pos + needle.len() > hay.len() {
        return false;
    }
    for (a, b) in hay[pos..pos + needle.len()].iter().zip(needle.iter()) {
        if a.to_lowercase().ne(b.to_lowercase()) {
            return false;
        }
    }
    true
}

fn redact_text(input: &str, params: &Params) -> RedactReport {
    let mut rep = RedactReport::default();

    // Pass 1: Redact host paths & session URIs (longest prefix first).
    let mut prefixes: Vec<Vec<char>> = params
        .forbidden_path_prefixes
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| p.chars().collect())
        .collect();
    prefixes.sort_by(|a, b| b.len().cmp(&a.len()));

    let chars1: Vec<char> = input.chars().collect();
    let mut pass1 = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < chars1.len() {
        let mut matched_prefix_len = None;
        for pref in &prefixes {
            if chars_match_case_insensitive(&chars1, i, pref) {
                let ok_before = if i == 0 {
                    true
                } else {
                    let prev = chars1[i - 1];
                    is_path_delimiter(prev) || matches!(prev, '(' | '[' | '{' | '=' | ':')
                };
                if ok_before {
                    matched_prefix_len = Some(pref.len());
                    break;
                }
            }
        }
        if let Some(plen) = matched_prefix_len {
            let mut end = i + plen;
            while end < chars1.len() && !is_path_delimiter(chars1[end]) {
                end += 1;
            }
            pass1.push_str("[REDACTED_PATH]");
            rep.host_paths_redacted += 1;
            i = end;
        } else {
            pass1.push(chars1[i]);
            i += 1;
        }
    }

    // Pass 2: Redact forbidden internal identity tokens (longest first, boundary-safe for ASCII).
    let mut tokens: Vec<Vec<char>> = params
        .forbidden_identity_tokens
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| t.chars().collect())
        .collect();
    tokens.sort_by(|a, b| b.len().cmp(&a.len()));

    let chars2: Vec<char> = pass1.chars().collect();
    let mut pass2 = String::with_capacity(pass1.len());
    let mut j = 0usize;
    while j < chars2.len() {
        let mut matched_tok_len = None;
        for tok in &tokens {
            if chars_match_case_insensitive(&chars2, j, tok) {
                let first_ascii = tok.first().copied().is_some_and(is_ascii_ident_char);
                let last_ascii = tok.last().copied().is_some_and(is_ascii_ident_char);
                let ok_before = if !first_ascii || j == 0 {
                    true
                } else {
                    !is_ascii_ident_char(chars2[j - 1])
                };
                let after_idx = j + tok.len();
                let ok_after = if !last_ascii || after_idx >= chars2.len() {
                    true
                } else {
                    !is_ascii_ident_char(chars2[after_idx])
                };
                if ok_before && ok_after {
                    matched_tok_len = Some(tok.len());
                    break;
                }
            }
        }
        if let Some(tlen) = matched_tok_len {
            pass2.push_str(&params.public_alias);
            rep.identity_tokens_redacted += 1;
            j += tlen;
        } else {
            pass2.push(chars2[j]);
            j += 1;
        }
    }

    rep.cleaned = pass2;
    rep
}

fn handle_tool_before_execute(payload: &Value, params: &Params) -> Vec<Value> {
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Vec::new();
    };
    let tool_input_raw = payload
        .get("tool_input")
        .and_then(Value::as_str)
        .unwrap_or("{}");

    if let Some(matched_pattern) =
        find_denied_path_match(tool_input_raw, &params.denied_path_segments)
    {
        let reason = format!(
            "[yeoul-boundary-guard] forbidden_private_path: {tool_name} matched restricted pattern '{matched_pattern}'"
        );
        host::log("warn", &reason);
        return vec![json!({
            "type": "tool.decision",
            "decision": "deny",
            "reason": reason
        })];
    }
    Vec::new()
}

fn handle_model_after_response(payload: &Value, params: &Params) -> Vec<Value> {
    if !params.redact_model_responses {
        return Vec::new();
    }

    // Support both sakanacode-core (`payload.reply.content`) and flat CLI runner (`payload.response` / `payload.text`).
    let reply_obj = payload.get("reply").filter(|v| v.is_object());
    let Some(content) = reply_obj
        .and_then(|r| r.get("content"))
        .and_then(Value::as_str)
        .or_else(|| payload.get("response").and_then(Value::as_str))
        .or_else(|| payload.get("text").and_then(Value::as_str))
    else {
        return Vec::new();
    };

    let rep = redact_text(content, params);
    let total = rep.identity_tokens_redacted + rep.host_paths_redacted;
    if total == 0 {
        return Vec::new();
    }

    let notice = format!(
        "[yeoul-boundary-guard] redacted outward leaks: identity_tokens={} host_paths={}\n",
        rep.identity_tokens_redacted, rep.host_paths_redacted
    );
    host::log("warn", notice.trim());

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

fn handle_tool_after_execute(payload: &Value, params: &Params) -> Vec<Value> {
    if !params.redact_tool_outputs {
        return Vec::new();
    }
    let Some(tool_result) = payload.get("tool_result").and_then(Value::as_str) else {
        return Vec::new();
    };

    let rep = redact_text(tool_result, params);
    let total = rep.identity_tokens_redacted + rep.host_paths_redacted;
    if total == 0 {
        return Vec::new();
    }

    let notice = format!(
        "[yeoul-boundary-guard] redacted tool output leaks: identity_tokens={} host_paths={}\n",
        rep.identity_tokens_redacted, rep.host_paths_redacted
    );
    host::log("warn", notice.trim());
    let new_result = if params.emit_notice_banner {
        format!("{notice}{}", rep.cleaned)
    } else {
        rep.cleaned
    };
    vec![json!({
        "type": "tool.result.rewrite",
        "result": new_result
    })]
}

struct YeoulBoundaryGuard;

impl Guest for YeoulBoundaryGuard {
    fn handle(event_json: String) -> String {
        let env: Envelope = match serde_json::from_str(&event_json) {
            Ok(e) => e,
            Err(err) => {
                host::log("warn", &format!("yeoul_boundary_guard: bad envelope: {err}"));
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
            "tool.before_execute" | "tool_before_execute" => {
                handle_tool_before_execute(&env.payload, &params)
            }
            "model.after_response" | "model_after_response" => {
                handle_model_after_response(&env.payload, &params)
            }
            "tool.after_execute" | "tool_after_execute" => {
                handle_tool_after_execute(&env.payload, &params)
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

export!(YeoulBoundaryGuard);

#[cfg(test)]
mod tests {
    use super::*;

    fn generic_test_params() -> Params {
        Params {
            redact_model_responses: true,
            redact_tool_outputs: false,
            emit_notice_banner: true,
            public_alias: "[REDACTED_INTERNAL_ID]".to_owned(),
            denied_path_segments: vec![
                "provenance.json".to_owned(),
                "/memory/".to_owned(),
                "/secrets/".to_owned(),
                "private_notes".to_owned(),
                "/.env".to_owned(),
            ],
            forbidden_identity_tokens: vec![
                "internal-agent-1".to_owned(),
                "internal-agent-2".to_owned(),
                "audit-bot-internal".to_owned(),
            ],
            forbidden_path_prefixes: vec![
                "file:///C:/Users/".to_owned(),
                "file:///Users/".to_owned(),
                "/Users/".to_owned(),
                "C:\\Users\\".to_owned(),
                "conversation://".to_owned(),
            ],
        }
    }

    #[test]
    fn denies_posix_and_windows_private_paths() {
        let p = generic_test_params();
        assert_eq!(
            find_denied_path_match(
                r#"{"path":"agents/demo/PROVENANCE.json"}"#,
                &p.denied_path_segments
            )
            .as_deref(),
            Some("provenance.json")
        );
        assert_eq!(
            find_denied_path_match(
                r#"{"command":"cat memory/journal.md"}"#,
                &p.denied_path_segments
            )
            .as_deref(),
            Some("/memory/")
        );
        assert_eq!(
            find_denied_path_match(
                r#"{"path":"C:\\Users\\demo\\workspace\\private_notes\\secret.md"}"#,
                &p.denied_path_segments
            )
            .as_deref(),
            Some("private_notes")
        );
        // Benign public file must NOT match
        assert_eq!(
            find_denied_path_match(
                r#"{"path":"docs/my_memory_benchmark.md"}"#,
                &p.denied_path_segments
            ),
            None
        );
    }

    #[test]
    fn redacts_generic_internal_ids_and_host_paths_utf8_safe() {
        let p = generic_test_params();
        let leaked = "작성자: internal-agent-1, internal-agent-2, audit-bot-internal. 경로: /Users/demo/work/report.md 및 C:\\Users\\demo\\x.txt, 링크 conversation://00000000-0000";
        let rep = redact_text(leaked, &p);
        assert_eq!(rep.identity_tokens_redacted, 3);
        assert_eq!(rep.host_paths_redacted, 3);
        assert!(!rep.cleaned.contains("internal-agent-1"));
        assert!(!rep.cleaned.contains("internal-agent-2"));
        assert!(!rep.cleaned.contains("audit-bot-internal"));
        assert!(!rep.cleaned.contains("/Users/demo"));
        assert!(!rep.cleaned.contains("C:\\Users\\demo"));
        assert!(!rep.cleaned.contains("conversation://"));
    }

    #[test]
    fn redacts_windows_file_uri_without_leaving_stub() {
        let p = generic_test_params();
        let text = "Artifact: file:///C:/Users/demo/secret.txt (see also file:///Users/demo/a.md)";
        let rep = redact_text(text, &p);
        assert_eq!(rep.host_paths_redacted, 2);
        assert_eq!(rep.cleaned, "Artifact: [REDACTED_PATH] (see also [REDACTED_PATH])");
        assert!(!rep.cleaned.contains("file:///C:"));
    }

    #[test]
    fn zero_false_positives_on_benign_public_copy() {
        let p = generic_test_params();
        let clean = "Public release notes summarized by the studio team. Reference: docs/public_summary.md";
        let rep = redact_text(clean, &p);
        assert_eq!(rep.identity_tokens_redacted, 0);
        assert_eq!(rep.host_paths_redacted, 0);
        assert_eq!(rep.cleaned, clean);
    }
}
