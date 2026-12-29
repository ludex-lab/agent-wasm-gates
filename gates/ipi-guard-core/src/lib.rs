//! Import-0 core WASM entrypoint (`naru_ipi_guard_core.wasm`, target `wasm32-unknown-unknown`)
//! sharing the exact `@naru/ipi-guard` sanitizer engine (`gates/ipi-guard/src/engine.rs`).
//!
//! Designed for `wasmi` / `no_std` AI OS kernel execution with zero WASI imports and a fixed
//! 32-byte little-endian result header matching `ai-os-abi::Verdict`.

#[allow(dead_code)]
#[path = "../../ipi-guard/src/engine.rs"]
mod engine;

use std::cell::UnsafeCell;

/// ABI version 1.
const ABI_VERSION: u32 = 1;
/// Gate version encoded as `(major << 16) | (minor << 8) | patch` -> `0.6.19` = `0x0000_0613`.
const GATE_VERSION: u32 = (0 << 16) | (6 << 8) | 19;

/// Flags bitmask for `inspect(ptr, len, flags)`. Pass `0` for standard defaults.
const FLAG_NO_PRESERVE_CODE_FENCES: u32 = 1 << 0;
const FLAG_NO_ALLOW_LEADING_BOM: u32 = 1 << 1;
const FLAG_STRICT_STRIP_ALL_JOINERS: u32 = 1 << 2;
const FLAG_NO_STRIP_HIDDEN_ATTR: u32 = 1 << 3;
const FLAG_NO_STRIP_MARKDOWN_REF_COMMENTS: u32 = 1 << 4;
const FLAG_NO_STRIP_SCRIPT_STYLE_COMMENTS: u32 = 1 << 5;

/// Reason bitmask returned in header word `[1]`.
const REASON_INVISIBLE_CHARS: u32 = 1 << 0;
const REASON_HTML_COMMENTS: u32 = 1 << 1;
const REASON_HIDDEN_TAGS: u32 = 1 << 2;
const REASON_CSS_OUT_OF_GRAMMAR: u32 = 1 << 3;
const REASON_FAIL_CLOSED_DENY: u32 = 1 << 4;
const REASON_INVALID_UTF8: u32 = 1 << 5;

/// Single-threaded guest state cell (WASM32 core module has no threads).
struct GuestState {
    header: [u32; 8],
    last_output: Vec<u8>,
}

struct SyncCell(UnsafeCell<GuestState>);
unsafe impl Sync for SyncCell {}

static STATE: SyncCell = SyncCell(UnsafeCell::new(GuestState {
    header: [0u32; 8],
    last_output: Vec::new(),
}));

#[no_mangle]
pub extern "C" fn abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn gate_version() -> u32 {
    GATE_VERSION
}

/// Allocates `len` bytes in guest linear memory (alignment 1). Returns `0` if `len == 0`.
#[no_mangle]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len == 0 {
        return 0;
    }
    let buf = vec![0u8; len as usize].into_boxed_slice();
    Box::into_raw(buf) as *mut u8 as usize as u32
}

/// Frees a buffer previously allocated by `alloc(len)`. No-op when `ptr == 0 || len == 0`.
#[no_mangle]
pub extern "C" fn dealloc(ptr: u32, len: u32) {
    if ptr == 0 || len == 0 {
        return;
    }
    unsafe {
        let slice_ptr = core::ptr::slice_from_raw_parts_mut(ptr as usize as *mut u8, len as usize);
        drop(Box::from_raw(slice_ptr));
    }
}

/// Inspects UTF-8 input bytes at `memory[ptr .. ptr + len]` and returns a pointer to an
/// 8-word (32-byte) little-endian result header:
/// - `[0]` `verdict`: `0 = Allow`, `1 = Rewrite`, `2 = Hold/Deny` (matches `ai-os-abi::Verdict`)
/// - `[1]` `reason_code`: bitmask (`0x01` invisible, `0x02` comments, `0x04` hidden_tags,
///                        `0x08` css_oog, `0x10` fail_closed_deny, `0x20` invalid_utf8)
/// - `[2]` `out_ptr`: linear memory pointer to cleaned UTF-8 bytes when `verdict == 1`, else `0`
/// - `[3]` `out_len`: byte length of cleaned UTF-8 bytes when `verdict == 1`, else `0`
/// - `[4]` `invisible_chars_stripped`
/// - `[5]` `html_comments_stripped`
/// - `[6]` `hidden_tags_stripped`
/// - `[7]` `css_out_of_grammar_stripped`
///
/// NOTE: On `Rewrite`, `out_ptr..out_ptr+out_len` contains ONLY the sanitized body (no English
/// notice prefix); the caller records telemetry in its own `GateReceipt`.
#[no_mangle]
pub extern "C" fn inspect(ptr: u32, len: u32, flags: u32) -> u32 {
    let state = unsafe { &mut *STATE.0.get() };
    state.last_output.clear();

    let input_bytes: &[u8] = if len == 0 {
        &[]
    } else if ptr == 0 {
        state.header = [2, REASON_INVALID_UTF8, 0, 0, 0, 0, 0, 0];
        return state.header.as_ptr() as usize as u32;
    } else {
        unsafe { core::slice::from_raw_parts(ptr as usize as *const u8, len as usize) }
    };

    let Ok(input_str) = core::str::from_utf8(input_bytes) else {
        state.header = [2, REASON_INVALID_UTF8, 0, 0, 0, 0, 0, 0];
        return state.header.as_ptr() as usize as u32;
    };

    let rep = engine::sanitize_text_with_options(
        input_str,
        (flags & FLAG_NO_PRESERVE_CODE_FENCES) == 0,
        (flags & FLAG_NO_ALLOW_LEADING_BOM) == 0,
        (flags & FLAG_STRICT_STRIP_ALL_JOINERS) != 0,
        (flags & FLAG_NO_STRIP_HIDDEN_ATTR) == 0,
        (flags & FLAG_NO_STRIP_MARKDOWN_REF_COMMENTS) == 0,
        (flags & FLAG_NO_STRIP_SCRIPT_STYLE_COMMENTS) == 0,
    );

    let mut reason: u32 = 0;
    if rep.invisible_chars_stripped > 0 {
        reason |= REASON_INVISIBLE_CHARS;
    }
    if rep.html_comments_stripped > 0 {
        reason |= REASON_HTML_COMMENTS;
    }
    if rep.hidden_tags_stripped > 0 {
        reason |= REASON_HIDDEN_TAGS;
    }
    if rep.css_out_of_grammar_stripped > 0 {
        reason |= REASON_CSS_OUT_OF_GRAMMAR;
    }
    if rep.fail_closed_deny {
        reason |= REASON_FAIL_CLOSED_DENY;
    }

    let total = rep.invisible_chars_stripped
        + rep.html_comments_stripped
        + rep.hidden_tags_stripped
        + rep.css_out_of_grammar_stripped;

    let (verdict, out_ptr, out_len) = if rep.fail_closed_deny {
        (2u32, 0u32, 0u32)
    } else if total > 0 {
        state.last_output = rep.cleaned.into_bytes();
        let p = if state.last_output.is_empty() {
            0u32
        } else {
            state.last_output.as_ptr() as usize as u32
        };
        (1u32, p, state.last_output.len() as u32)
    } else {
        (0u32, 0u32, 0u32)
    };

    state.header = [
        verdict,
        reason,
        out_ptr,
        out_len,
        rep.invisible_chars_stripped.min(u32::MAX as usize) as u32,
        rep.html_comments_stripped.min(u32::MAX as usize) as u32,
        rep.hidden_tags_stripped.min(u32::MAX as usize) as u32,
        rep.css_out_of_grammar_stripped.min(u32::MAX as usize) as u32,
    ];
    state.header.as_ptr() as usize as u32
}
