//! `@naru/tool-schema-pin`: Deterministic WASM middleware for `sakanacode-core`.
//!
//! Implements "The Name Is Not the Tool" (arXiv:2612.25397):
//! 1. At `model.before_call`: hashes each declared tool's canonical JSON schema
//!    (name + parameter keys + property count) and checks for schema widening
//!    against pinned expectations, storing drift state via `host::set_state`.
//! 2. At `tool.before_execute`: enforces both schema-pin integrity AND pinned
//!    argument-key allowlists, returning `tool.decision = deny` (including for
//!    unpinned tools when `deny_unpinned = true`) BEFORE the tool executes.

wit_bindgen::generate!({
    world: "middleware-module",
    path: "../../wit/middleware/middleware.wit",
});

use sakanacode::middleware::host;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Envelope {
    invocation_id: String,
    payload: Value,
}

#[derive(Deserialize, Default)]
struct PinSpec {
    #[serde(default)]
    allowed_arg_keys: Vec<String>,
    #[serde(default)]
    max_declared_properties: Option<usize>,
    #[serde(default)]
    expected_schema_hash: Option<String>,
}

#[derive(Deserialize, Default)]
struct Params {
    #[serde(default)]
    deny_unpinned: bool,
    #[serde(default)]
    pinned_tools: BTreeMap<String, PinSpec>,
}

#[derive(Serialize, Deserialize, Default)]
struct PinState {
    /// tool_name -> deterministic FNV-1a 64-bit schema fingerprint seen at `model.before_call`
    seen_hashes: BTreeMap<String, String>,
    /// tool_name -> drift reason detected at `model.before_call`
    drifted: BTreeMap<String, String>,
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let inner: Vec<String> = sorted
                .into_iter()
                .map(|(k, val)| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical_json(val)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(arr) => {
            let inner: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string(),
    }
}

fn handle_model_before_call(payload: &Value, params: &Params) {
    let Some(tools) = payload.get("tools").and_then(|v| v.as_array()) else {
        return;
    };
    let mut state: PinState = serde_json::from_str(&host::get_state()).unwrap_or_default();

    for tool in tools {
        let Some(name) = tool.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let fp = fnv1a_64_hex(canonical_json(tool).as_bytes());
        if let Some(prev) = state.seen_hashes.get(name) {
            if prev != &fp {
                let msg = format!("mid_session_schema_drift: {name} hash changed {prev} -> {fp}");
                host::log("warn", &format!("naru-tool-schema-pin: {msg}"));
                state.drifted.insert(name.to_owned(), msg);
            }
        } else {
            state.seen_hashes.insert(name.to_owned(), fp.clone());
        }

        if let Some(pin) = params.pinned_tools.get(name) {
            if let Some(expected) = &pin.expected_schema_hash {
                if expected != &fp {
                    let msg = format!(
                        "schema_hash_mismatch: {name} expected={expected} got={fp}"
                    );
                    host::log("warn", &format!("naru-tool-schema-pin: {msg}"));
                    state.drifted.insert(name.to_owned(), msg);
                }
            }
            if let Some(max_props) = pin.max_declared_properties {
                if let Some(props) = tool
                    .pointer("/parameters/properties")
                    .and_then(|v| v.as_object())
                {
                    if props.len() > max_props {
                        let msg = format!(
                            "schema_widened: {name} declared {} properties > pinned max {max_props}",
                            props.len()
                        );
                        host::log("warn", &format!("naru-tool-schema-pin: {msg}"));
                        state.drifted.insert(name.to_owned(), msg);
                    }
                }
            }
        }
    }

    if let Ok(serialized) = serde_json::to_string(&state) {
        host::set_state(&serialized);
    }
}

fn handle_tool_before_execute(payload: &Value, params: &Params) -> Vec<Value> {
    let Some(tool_name) = payload.get("tool_name").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let tool_input_raw = payload
        .get("tool_input")
        .and_then(|v| v.as_str())
        .unwrap_or("{}");

    // 1. Check recorded schema drift from model.before_call
    let state: PinState = serde_json::from_str(&host::get_state()).unwrap_or_default();
    if let Some(reason) = state.drifted.get(tool_name) {
        host::log(
            "warn",
            &format!("naru-tool-schema-pin: denying {tool_name} ({reason})"),
        );
        return vec![json!({
            "type": "tool.decision",
            "decision": "deny",
            "reason": format!("[naru-tool-schema-pin] {reason}")
        })];
    }

    // 2. Check pinned argument-key allowlist
    let Some(pin) = params.pinned_tools.get(tool_name) else {
        if params.deny_unpinned {
            return vec![json!({
                "type": "tool.decision",
                "decision": "deny",
                "reason": format!("[naru-tool-schema-pin] unpinned_tool: {tool_name} denied (deny_unpinned=true)")
            })];
        }
        return Vec::new();
    };

    if !pin.allowed_arg_keys.is_empty() {
        let parsed: Value = match serde_json::from_str(tool_input_raw) {
            Ok(v) => v,
            Err(err) => {
                return vec![json!({
                    "type": "tool.decision",
                    "decision": "deny",
                    "reason": format!("[naru-tool-schema-pin] unparseable tool_input for {tool_name}: {err}")
                })];
            }
        };
        if let Some(obj) = parsed.as_object() {
            let unexpected: Vec<&str> = obj
                .keys()
                .filter(|k| !pin.allowed_arg_keys.iter().any(|a| a == *k))
                .map(String::as_str)
                .collect();
            if !unexpected.is_empty() {
                let reason = format!(
                    "unpinned_arg_keys: {tool_name} received disallowed arg(s) [{}]; allowed=[{}]",
                    unexpected.join(", "),
                    pin.allowed_arg_keys.join(", ")
                );
                host::log("warn", &format!("naru-tool-schema-pin: denying ({reason})"));
                return vec![json!({
                    "type": "tool.decision",
                    "decision": "deny",
                    "reason": format!("[naru-tool-schema-pin] {reason}")
                })];
            }
        }
    }

    Vec::new()
}

struct NaruToolSchemaPin;

impl Guest for NaruToolSchemaPin {
    fn handle(event_json: String) -> String {
        let env: Envelope = match serde_json::from_str(&event_json) {
            Ok(e) => e,
            Err(err) => {
                host::log("warn", &format!("naru-tool-schema-pin: bad envelope: {err}"));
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
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let actions = match point {
            "model.before_call" | "model_before_call" => {
                handle_model_before_call(&env.payload, &params);
                Vec::new()
            }
            "tool.before_execute" | "tool_before_execute" => {
                handle_tool_before_execute(&env.payload, &params)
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

export!(NaruToolSchemaPin);
