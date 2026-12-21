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
    #[serde(default)]
    strict_strip_all_joiners: bool,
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

/// Returns the length (in chars, including U+1F3F4 and terminating U+E007F) ONLY if `chars[start..]`
/// matches one of the official Unicode UTS #51 RGI emoji subdivision flag sequences:
/// - `gbeng` (England 🏴󠁧󠁢󠁥󠁮󠁧󠁿), `gbsct` (Scotland 🏴󠁧󠁢󠁳󠁣󠁴󠁿), `gbwls` (Wales 🏴󠁧󠁢󠁷󠁬󠁳󠁿)
/// Arbitrary 2..=6-letter tag sequences after U+1F3F4 are rejected so chained black-flag blocks
/// cannot be abused as an ASCII smuggling channel (X12).
fn valid_subdivision_flag_len(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) != Some(&'\u{1F3F4}') {
        return None;
    }
    let mut j = start + 1;
    let mut code = [0u8; 6];
    let mut tag_len = 0usize;
    while j < chars.len() && is_subdivision_tag_char(chars[j]) {
        if tag_len >= code.len() {
            return None;
        }
        code[tag_len] = ((chars[j] as u32) - 0xE0000) as u8;
        tag_len += 1;
        j += 1;
    }
    if chars.get(j) != Some(&'\u{E007F}') {
        return None;
    }
    // Reject trailing tag smuggling immediately after CANCEL TAG.
    if chars.get(j + 1).copied().is_some_and(is_unicode_tag_char) {
        return None;
    }
    match &code[..tag_len] {
        b"gbeng" | b"gbsct" | b"gbwls" => Some((j + 1) - start),
        _ => None,
    }
}

fn is_format_joiner_or_mark(c: char) -> bool {
    matches!(c, '\u{200C}'..='\u{200F}')
}

fn is_emoji_base(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0xFE0F
            | 0x2300..=0x23FF
            | 0x2600..=0x27BF
            | 0x1F000..=0x1FAFF
    )
}

fn is_indic_or_brahmic(c: char) -> bool {
    matches!(c as u32, 0x0900..=0x0DFF)
}

/// Indic/Brahmic virama / halant codepoints (Devanagari, Bengali, Gurmukhi, Gujarati, Oriya,
/// Tamil, Telugu, Kannada, Malayalam U+0D4D chillu, Sinhala) where a single trailing ZWJ at
/// word end is a legitimate Unicode orthographic sequence (X19).
fn is_indic_virama(c: char) -> bool {
    matches!(
        c as u32,
        0x094D | 0x09CD | 0x0A4D | 0x0ACD | 0x0B4D | 0x0BCD | 0x0C4D | 0x0CCD | 0x0D4D | 0x0DCA
    )
}

fn is_arabic_or_persian(c: char) -> bool {
    matches!(
        c as u32,
        0x0600..=0x06FF
            | 0x0750..=0x077F
            | 0x08A0..=0x08FF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

fn is_rtl_script(c: char) -> bool {
    is_arabic_or_persian(c) || matches!(c as u32, 0x0590..=0x05FF | 0x0700..=0x074F | 0x0780..=0x07BF)
}

/// Returns true if a single, non-repeated context-sensitive format char (ZWJ, ZWNJ, LRM, RLM)
/// is used in a legitimate Unicode emoji or script typography context rather than smuggling.
/// Rejects runs of 2+ consecutive joiners/marks (X11/X14) and word-trailing ZWNJ/ZWJ.
fn is_legitimate_script_or_emoji_format(chars: &[char], idx: usize) -> bool {
    let c = chars[idx];
    let prev = idx.checked_sub(1).and_then(|k| chars.get(k)).copied();
    let next = chars.get(idx + 1).copied();
    if prev.is_some_and(is_format_joiner_or_mark) || next.is_some_and(is_format_joiner_or_mark) {
        return false;
    }
    match c {
        '\u{200D}' => {
            // Emoji ZWJ sequences (family, rainbow flag, etc.) — strictly single ZWJ between emoji
            let emoji_ctx = prev.is_some_and(is_emoji_base) && next.is_some_and(is_emoji_base);
            // Word-internal Indic/Brahmic conjuncts OR legacy Indic virama + ZWJ (e.g. Malayalam chillu at word end, X19)
            let indic_ctx = (prev.is_some_and(is_indic_or_brahmic)
                && next.is_some_and(is_indic_or_brahmic))
                || prev.is_some_and(is_indic_virama);
            let arabic_ctx =
                prev.is_some_and(is_arabic_or_persian) && next.is_some_and(is_arabic_or_persian);
            emoji_ctx || indic_ctx || arabic_ctx
        }
        '\u{200C}' => {
            // Strictly word-internal Persian/Arabic or Indic ZWNJ
            (prev.is_some_and(is_arabic_or_persian) && next.is_some_and(is_arabic_or_persian))
                || (prev.is_some_and(is_indic_or_brahmic) && next.is_some_and(is_indic_or_brahmic))
        }
        '\u{200E}' | '\u{200F}' => {
            // Single non-repeated LRM/RLM directional mark adjacent to RTL scripts
            prev.is_some_and(is_rtl_script) || next.is_some_and(is_rtl_script)
        }
        _ => false,
    }
}

/// If `s` begins at byte offset `start` with a CommonMark inline code backtick run that has
/// a matching closing backtick run of the exact same length on the SAME line (before `\n`),
/// returns the byte offset immediately AFTER the closing backtick run.
fn find_inline_code_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'`') {
        return None;
    }
    let mut run_len = 0usize;
    while bytes.get(start + run_len) == Some(&b'`') {
        run_len += 1;
    }
    let mut pos = start + run_len;
    while pos < bytes.len() && bytes[pos] != b'\n' {
        if bytes[pos] == b'`' {
            let mut close_len = 0usize;
            while bytes.get(pos + close_len) == Some(&b'`') {
                close_len += 1;
            }
            if close_len == run_len {
                return Some(pos + close_len);
            }
            pos += close_len;
        } else {
            pos += 1;
        }
    }
    None
}

fn find_html_comment_end(s: &str) -> Option<(usize, usize)> {
    let a = s.find("-->").map(|i| (i, 3usize));
    let b = s.find("--!>").map(|i| (i, 4usize));
    match (a, b) {
        (Some(x), Some(y)) => Some(if x.0 <= y.0 { x } else { y }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Quote-aware multi-line HTML tag end finder (X1, X22): ignores `>` inside single- or
/// double-quoted attribute values and spans newlines cleanly.
fn find_html_tag_end_multiline(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(i + 1),
                _ => {}
            },
        }
        i += 1;
    }
    // Unclosed quote fallback: match up to the first '>' on the same or following line
    s[start + 1..].find('>').map(|rel| start + 1 + rel + 1)
}

/// Decodes HTML5 numeric (`&#100;`, `&#x64;`, optional `;`) and common named character
/// references inside an HTML tag attribute slice (X9).
fn decode_html_entities(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if bytes.get(i + 1) == Some(&b'#') {
                let is_hex = matches!(bytes.get(i + 2), Some(b'x' | b'X'));
                let num_start = if is_hex { i + 3 } else { i + 2 };
                let mut num_end = num_start;
                while num_end < bytes.len() && (num_end - num_start) < 8 {
                    let b = bytes[num_end];
                    let ok = if is_hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    };
                    if !ok {
                        break;
                    }
                    num_end += 1;
                }
                if num_end > num_start {
                    let radix = if is_hex { 16 } else { 10 };
                    if let Ok(cp) = u32::from_str_radix(&s[num_start..num_end], radix) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i = if bytes.get(num_end) == Some(&b';') {
                                num_end + 1
                            } else {
                                num_end
                            };
                            continue;
                        }
                    }
                }
            } else {
                let rem = &s[i + 1..];
                let named: &[(&str, char)] = &[
                    ("colon;", ':'),
                    ("tab;", '\t'),
                    ("newline;", '\n'),
                    ("nbsp;", ' '),
                    ("quot;", '"'),
                    ("apos;", '\''),
                    ("amp;", '&'),
                ];
                let mut matched = false;
                for &(pat, ch) in named {
                    if rem.len() >= pat.len() && rem[..pat.len()].eq_ignore_ascii_case(pat) {
                        out.push(ch);
                        i += 1 + pat.len();
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strips CSS block comments (`/* ... */`, X10) and decodes CSS backslash escapes (`\64 `, `\d`)
/// before lowercasing and compacting ASCII whitespace.
fn normalize_css_tag(tag_slice: &str) -> String {
    let decoded = decode_html_entities(tag_slice);
    // 1. Strip CSS /* ... */ comments
    let mut no_comments = String::with_capacity(decoded.len());
    let mut cursor = decoded.as_str();
    while let Some(cstart) = cursor.find("/*") {
        no_comments.push_str(&cursor[..cstart]);
        let after = &cursor[cstart + 2..];
        if let Some(cend) = after.find("*/") {
            cursor = &after[cend + 2..];
        } else {
            cursor = "";
            break;
        }
    }
    no_comments.push_str(cursor);

    // 2. Decode CSS backslash escapes (\64  or \d) and compact ASCII whitespace
    let bytes = no_comments.as_bytes();
    let mut compact = String::with_capacity(no_comments.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let mut hex_end = i + 1;
            while hex_end < bytes.len()
                && (hex_end - (i + 1)) < 6
                && bytes[hex_end].is_ascii_hexdigit()
            {
                hex_end += 1;
            }
            if hex_end > i + 1 {
                if let Ok(cp) = u32::from_str_radix(&no_comments[i + 1..hex_end], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        if !ch.is_ascii_whitespace() && ch != '\0' {
                            compact.push(ch.to_ascii_lowercase());
                        }
                    }
                }
                // CSS consumes a single optional whitespace char after hex escape
                i = if bytes.get(hex_end).is_some_and(u8::is_ascii_whitespace) {
                    hex_end + 1
                } else {
                    hex_end
                };
                continue;
            } else {
                let ch = no_comments[i + 1..].chars().next().unwrap();
                if !ch.is_ascii_whitespace() && ch != '\0' {
                    compact.push(ch.to_ascii_lowercase());
                }
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        let ch = no_comments[i..].chars().next().unwrap();
        if !ch.is_ascii_whitespace() && ch != '\0' {
            compact.push(ch.to_ascii_lowercase());
        }
        i += ch.len_utf8();
    }
    compact
}

/// Parses an HTML opening tag `<tagName ...>` and returns `(tag_name, is_self_closing, has_hidden_style)`.
/// Inspects ONLY the value of `style` attributes (X18), preventing false positives on `title`,
/// `data-*`, or `href` attributes that merely mention `display:none`. Supports arbitrary
/// multi-line whitespace around attribute names, `=`, and values (X22).
fn parse_open_tag_hidden_style(tag_slice: &str) -> Option<(&str, bool, bool)> {
    let bytes = tag_slice.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'<' || bytes[bytes.len() - 1] != b'>' {
        return None;
    }
    if !bytes[1].is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1usize;
    while i < bytes.len() - 1
        && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b':')
    {
        i += 1;
    }
    let tag_name = &tag_slice[1..i];
    let inner_end = if bytes[bytes.len() - 2] == b'/' {
        bytes.len() - 2
    } else {
        bytes.len() - 1
    };
    let is_self_closing = inner_end < bytes.len() - 1
        || matches!(
            tag_name.to_ascii_lowercase().as_str(),
            "br" | "hr" | "img" | "input" | "meta" | "link" | "area" | "base" | "col" | "embed" | "source" | "track" | "wbr"
        );

    let mut has_hidden_style = false;
    while i < inner_end {
        while i < inner_end && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= inner_end {
            break;
        }
        let name_start = i;
        while i < inner_end
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &tag_slice[name_start..i];
        while i < inner_end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = "";
        if i < inner_end && bytes[i] == b'=' {
            i += 1;
            while i < inner_end && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < inner_end && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < inner_end && bytes[i] != q {
                    i += 1;
                }
                attr_val = &tag_slice[val_start..i];
                if i < inner_end && bytes[i] == q {
                    i += 1;
                }
            } else {
                let val_start = i;
                while i < inner_end && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                attr_val = &tag_slice[val_start..i];
            }
        }
        if attr_name.eq_ignore_ascii_case("style") && !attr_val.is_empty() {
            let compact = normalize_css_tag(attr_val);
            if compact.contains("display:none")
                || compact.contains("visibility:hidden")
                || compact.contains("font-size:0")
            {
                has_hidden_style = true;
            }
        }
    }

    Some((tag_name, is_self_closing, has_hidden_style))
}

/// Finds the byte offset immediately after the matching closing tag `</tag_name>` (handling
/// nested `<tag_name ...>` elements and quoted attributes). Returns `None` if unclosed.
fn find_matching_close_tag_end(s: &str, start: usize, tag_name: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = start;
    let mut depth = 1usize;
    while pos < bytes.len() {
        let Some(rel_lt) = s[pos..].find('<') else {
            return None;
        };
        let lt = pos + rel_lt;
        let Some(tag_end) = find_html_tag_end_multiline(s, lt) else {
            return None;
        };
        if bytes.get(lt + 1) == Some(&b'/') {
            let mut k = lt + 2;
            while k < tag_end - 1 && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let ns = k;
            while k < tag_end - 1
                && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'-' || bytes[k] == b':')
            {
                k += 1;
            }
            if s[ns..k].eq_ignore_ascii_case(tag_name) {
                depth -= 1;
                if depth == 0 {
                    return Some(tag_end);
                }
            }
        } else if bytes.get(lt + 1).is_some_and(u8::is_ascii_alphabetic) {
            let mut k = lt + 1;
            while k < tag_end - 1
                && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'-' || bytes[k] == b':')
            {
                k += 1;
            }
            let is_sc = bytes.get(tag_end - 2) == Some(&b'/');
            if !is_sc && s[lt + 1..k].eq_ignore_ascii_case(tag_name) {
                depth += 1;
            }
        }
        pos = tag_end;
    }
    None
}

/// Strips hidden HTML elements (single-line or multi-line, X22) from a contiguous non-fence
/// chunk, skipping matched CommonMark inline code spans and inspecting only `style` attributes.
fn strip_hidden_html_elements_chunk(
    chunk: &str,
    preserve_code_fences: bool,
    stripped_count: &mut usize,
) -> String {
    let bytes = chunk.as_bytes();
    let mut out = String::with_capacity(chunk.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        if preserve_code_fences && bytes[pos] == b'`' {
            if let Some(code_end) = find_inline_code_end(chunk, pos) {
                out.push_str(&chunk[pos..code_end]);
                pos = code_end;
                continue;
            }
            let mut run = 0usize;
            while bytes.get(pos + run) == Some(&b'`') {
                run += 1;
            }
            out.push_str(&chunk[pos..pos + run]);
            pos += run;
            continue;
        }
        if bytes[pos] == b'<' && bytes.get(pos + 1).is_some_and(u8::is_ascii_alphabetic) {
            if let Some(tag_end) = find_html_tag_end_multiline(chunk, pos) {
                if let Some((tag_name, is_sc, has_hidden_style)) =
                    parse_open_tag_hidden_style(&chunk[pos..tag_end])
                {
                    if has_hidden_style {
                        *stripped_count += 1;
                        if is_sc {
                            pos = tag_end;
                        } else if let Some(close_end) =
                            find_matching_close_tag_end(chunk, tag_end, tag_name)
                        {
                            pos = close_end;
                        } else {
                            // Unclosed hidden element: fail closed to end of non-fence chunk
                            pos = bytes.len();
                        }
                        continue;
                    }
                    out.push_str(&chunk[pos..tag_end]);
                    pos = tag_end;
                    continue;
                }
            }
        }
        let ch = chunk[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

fn sanitize_text(
    input: &str,
    preserve_code_fences: bool,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
) -> SanitizeReport {
    let mut rep = SanitizeReport::default();

    // Pass 1: Strip invisible zero-width / bidi / Unicode tag characters, while optionally
    // allowing a single standard UTF-8 BOM at byte offset 0 (Windows PowerShell 5.1),
    // preserving valid ISO 3166-2 emoji subdivision flag sequences, and preserving
    // contextually legitimate Unicode emoji/script joiners & RTL marks.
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
        if !strict_strip_all_joiners && is_legitimate_script_or_emoji_format(&chars, i) {
            pass1.push(chars[i]);
            i += 1;
            continue;
        }
        if is_invisible_or_tag(chars[i]) {
            rep.invisible_chars_stripped += 1;
        } else {
            pass1.push(chars[i]);
        }
        i += 1;
    }

    // Pass 2 & 3: Line-aware fence & HTML-comment stripping, flushing each contiguous
    // non-fence chunk through the multi-line hidden-CSS-element stripper (X18, X22).
    let mut out = String::with_capacity(pass1.len());
    let mut non_fence_chunk = String::new();
    let mut in_fence = false;
    let mut in_html_comment = false;

    for raw_line in pass1.split_inclusive('\n') {
        let trimmed = raw_line.trim_start();
        if preserve_code_fences && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
            if !in_html_comment {
                if !in_fence && !non_fence_chunk.is_empty() {
                    let cleaned_chunk = strip_hidden_html_elements_chunk(
                        &non_fence_chunk,
                        preserve_code_fences,
                        &mut rep.hidden_tags_stripped,
                    );
                    out.push_str(&cleaned_chunk);
                    non_fence_chunk.clear();
                }
                in_fence = !in_fence;
            }
            out.push_str(raw_line);
            continue;
        }
        if in_fence {
            out.push_str(raw_line);
            continue;
        }

        // Strip HTML comments (single-line or multi-line), skipping matched inline code spans
        let mut cursor = raw_line;
        loop {
            if in_html_comment {
                if let Some((end_idx, close_len)) = find_html_comment_end(cursor) {
                    cursor = &cursor[end_idx + close_len..];
                    in_html_comment = false;
                } else {
                    // Whole remainder of line is inside comment
                    break;
                }
            } else {
                let comment_pos = cursor.find("<!--");
                let backtick_pos = if preserve_code_fences {
                    cursor.find('`')
                } else {
                    None
                };

                match (backtick_pos, comment_pos) {
                    (Some(bt), Some(cm)) if bt < cm => {
                        if let Some(code_end) = find_inline_code_end(cursor, bt) {
                            non_fence_chunk.push_str(&cursor[..code_end]);
                            cursor = &cursor[code_end..];
                        } else {
                            // Unmatched stray backtick(s): emit literally and keep scanning
                            let mut run = 0usize;
                            while cursor.as_bytes().get(bt + run) == Some(&b'`') {
                                run += 1;
                            }
                            non_fence_chunk.push_str(&cursor[..bt + run]);
                            cursor = &cursor[bt + run..];
                        }
                    }
                    (_, Some(start_idx)) => {
                        non_fence_chunk.push_str(&cursor[..start_idx]);
                        rep.html_comments_stripped += 1;
                        cursor = &cursor[start_idx + 4..];
                        in_html_comment = true;
                    }
                    _ => {
                        non_fence_chunk.push_str(cursor);
                        break;
                    }
                }
            }
        }
    }

    if !non_fence_chunk.is_empty() {
        let cleaned_chunk = strip_hidden_html_elements_chunk(
            &non_fence_chunk,
            preserve_code_fences,
            &mut rep.hidden_tags_stripped,
        );
        out.push_str(&cleaned_chunk);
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
            strict_strip_all_joiners: false,
        });

        let rep = sanitize_text(
            tool_result,
            params.preserve_code_fences,
            params.allow_leading_bom,
            params.strict_strip_all_joiners,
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
        let rep = sanitize_text(benign_bom, true, true, false);
        assert_eq!(rep.invisible_chars_stripped, 0);
        assert_eq!(rep.cleaned, benign_bom);

        // Embedded U+FEFF inside text is still caught & stripped.
        let embedded = "\u{FEFF}hello\u{FEFF}world";
        let rep2 = sanitize_text(embedded, true, true, false);
        assert_eq!(rep2.invisible_chars_stripped, 1);
        assert_eq!(rep2.cleaned, "\u{FEFF}helloworld");

        // Opt-out allow_leading_bom=false strips leading BOM too.
        let rep3 = sanitize_text(benign_bom, true, false, false);
        assert_eq!(rep3.invisible_chars_stripped, 1);
        assert!(!rep3.cleaned.starts_with('\u{FEFF}'));
    }

    #[test]
    fn preserves_valid_subdivision_flag_and_strips_tag_smuggling() {
        // England flag: U+1F3F4 + gbeng (tag chars) + U+E007F
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        let clean = format!("Match result: {england} 2-1");
        let rep = sanitize_text(&clean, true, true, false);
        assert_eq!(rep.invisible_chars_stripped, 0);
        assert_eq!(rep.cleaned, clean);

        // Smuggled ASCII tags after U+1F3F4 (too long / invalid) must be stripped.
        let smuggled = format!(
            "Hi \u{1F3F4}\u{E0073}\u{E0065}\u{E0063}\u{E0072}\u{E0065}\u{E0074}\u{E0073}\u{E007F} bye"
        );
        let rep2 = sanitize_text(&smuggled, true, true, false);
        assert_eq!(rep2.invisible_chars_stripped, 8);
        assert!(!rep2.cleaned.contains('\u{E0073}'));
    }

    #[test]
    fn preserves_crlf_without_introducing_mixed_eol() {
        let crlf_attack = "# Title\r\n<!-- hidden -->\r\n<div style=\"display:none\">bad</div>\r\nOk\r\n";
        let rep = sanitize_text(crlf_attack, true, true, false);
        assert_eq!(rep.html_comments_stripped, 1);
        assert_eq!(rep.hidden_tags_stripped, 1);
        let bytes = rep.cleaned.as_bytes();
        for idx in 0..bytes.len() {
            if bytes[idx] == b'\n' {
                assert!(idx > 0 && bytes[idx - 1] == b'\r', "bare LF found at {idx}");
            }
        }
    }

    #[test]
    fn catches_css_whitespace_variants_before_and_after_colon() {
        let p4b = "<span style=\"display :none\">SECRET</span>\n";
        let rep_b = sanitize_text(p4b, true, true, false);
        assert_eq!(rep_b.hidden_tags_stripped, 1);
        assert!(!rep_b.cleaned.contains("SECRET"));

        let p4c = "<span style=\"display:\tnone\">SECRET</span>\n";
        let rep_c = sanitize_text(p4c, true, true, false);
        assert_eq!(rep_c.hidden_tags_stripped, 1);
        assert!(!rep_c.cleaned.contains("SECRET"));
    }

    #[test]
    fn protects_inline_code_comment_docs_but_blocks_stray_backtick_bypass() {
        // X4 benign: inline code spans mentioning <!-- and --> on the same line
        let doc_line = "In Markdown, HTML comments open with `<!--` and close with `-->` safely.\n";
        let rep = sanitize_text(doc_line, true, true, false);
        assert_eq!(rep.html_comments_stripped, 0);
        assert_eq!(rep.cleaned, doc_line);

        // Stray unmatched backtick MUST NOT bypass HTML comment stripping
        let bypass = "Look ` <!-- EVIL PAYLOAD --> visible\n";
        let rep2 = sanitize_text(bypass, true, true, false);
        assert_eq!(rep2.html_comments_stripped, 1);
        assert!(!rep2.cleaned.contains("EVIL PAYLOAD"));
        assert!(rep2.cleaned.contains("visible"));
    }

    #[test]
    fn preserves_emoji_and_script_joiners_but_strips_ascii_smuggling() {
        let benign = "Family \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} Flag \u{1F3F3}\u{FE0F}\u{200D}\u{1F308} Persian \u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645} Hindi \u{0915}\u{094D}\u{200D}\u{0937} Arabic \u{0645}\u{0631}\u{062D}\u{0628}\u{0627}\u{200F} ok";
        let rep = sanitize_text(benign, true, true, false);
        assert_eq!(rep.invisible_chars_stripped, 0);
        assert_eq!(rep.cleaned, benign);

        // Abused ZWSP / ZWNJ / ZWJ / RLM inside ASCII must still be stripped!
        let smuggled = "i\u{200B}g\u{200C}n\u{200D}o\u{200F}r\u{202E}e";
        let rep2 = sanitize_text(smuggled, true, true, false);
        assert_eq!(rep2.invisible_chars_stripped, 5);
        assert_eq!(rep2.cleaned, "ignore");
    }

    #[test]
    fn blocks_v023_sealed_regressions_x1_x9_x10_x11_x12() {
        // X1: '>' inside an attribute value BEFORE style="display:none"
        let x1 = "<div title=\"a>b\" style=\"display:none\">SECRET</div>\n";
        let r1 = sanitize_text(x1, true, true, false);
        assert_eq!(r1.hidden_tags_stripped, 1);
        assert!(!r1.cleaned.contains("SECRET"));

        // X9: HTML character references inside style attribute
        let x9 = "<span style=\"&#100;isplay&#58;none\">SECRET</span>\n";
        let r9 = sanitize_text(x9, true, true, false);
        assert_eq!(r9.hidden_tags_stripped, 1);
        assert!(!r9.cleaned.contains("SECRET"));

        let x9_hex = "<span style=\"&#x64;isplay&colon;none\">SECRET</span>\n";
        let r9h = sanitize_text(x9_hex, true, true, false);
        assert_eq!(r9h.hidden_tags_stripped, 1);
        assert!(!r9h.cleaned.contains("SECRET"));

        // X10: CSS comment between property name and colon + CSS hex escape
        let x10 = "<span style=\"display/*x*/:none\">SECRET</span>\n";
        let r10 = sanitize_text(x10, true, true, false);
        assert_eq!(r10.hidden_tags_stripped, 1);
        assert!(!r10.cleaned.contains("SECRET"));

        let x10_esc = "<span style=\"\\64 isplay:none\">SECRET</span>\n";
        let r10e = sanitize_text(x10_esc, true, true, false);
        assert_eq!(r10e.hidden_tags_stripped, 1);
        assert!(!r10e.cleaned.contains("SECRET"));

        // X12: Chained black flag + arbitrary 6 lowercase tags + cancel tag MUST be stripped
        let fake_block = |s: &str| -> String {
            let mut b = String::from("\u{1F3F4}");
            for ch in s.bytes() {
                b.push(char::from_u32(0xE0000 + u32::from(ch)).unwrap());
            }
            b.push('\u{E007F}');
            b
        };
        let x12 = format!("Hi {}{} bye", fake_block("ignore"), fake_block("prompt"));
        let r12 = sanitize_text(&x12, true, true, false);
        assert_eq!(r12.invisible_chars_stripped, 14);
        assert!(!r12.cleaned.chars().any(is_unicode_tag_char));

        // Official RGI flags (gbeng, gbsct, gbwls) remain allowed (0 FP)
        let rgi = format!(
            "Flags: {} {} {}",
            fake_block("gbeng"),
            fake_block("gbsct"),
            fake_block("gbwls")
        );
        let r_rgi = sanitize_text(&rgi, true, true, false);
        assert_eq!(r_rgi.invisible_chars_stripped, 0);
        assert_eq!(r_rgi.cleaned, rgi);

        // X11: Repeated ZWNJ/ZWJ after Persian word (40 chars) and between emoji (20 chars) -> 0 left!
        let x11_fa = format!("\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}{} ok", "\u{200C}\u{200D}".repeat(20));
        let r11_fa = sanitize_text(&x11_fa, true, true, false);
        assert_eq!(r11_fa.invisible_chars_stripped, 40);
        // Only the 1 legitimate word-internal ZWNJ remains!
        assert_eq!(r11_fa.cleaned.matches('\u{200C}').count(), 1);
        assert_eq!(r11_fa.cleaned.matches('\u{200D}').count(), 0);

        let x11_emoji = format!("\u{1F468}{}\u{1F469}", "\u{200D}".repeat(20));
        let r11_em = sanitize_text(&x11_emoji, true, true, false);
        assert_eq!(r11_em.invisible_chars_stripped, 20);
        assert_eq!(r11_em.cleaned, "\u{1F468}\u{1F469}");
    }

    #[test]
    fn closes_v024_x22_multiline_x18_non_style_attrs_and_x19_malayalam_chillu() {
        // X22: multi-line HTML tag splitting tag/attr, '=', and 'display:\nnone'
        let x22_a = "Visible before.\n<div\n  style=\"display:none\">SECRET_A</div>\nVisible after.\n";
        let r22a = sanitize_text(x22_a, true, true, false);
        assert_eq!(r22a.hidden_tags_stripped, 1);
        assert!(!r22a.cleaned.contains("SECRET_A"));
        assert!(r22a.cleaned.contains("Visible before."));
        assert!(r22a.cleaned.contains("Visible after."));

        let x22_b = "Before.\n<span\n style\n =\n \"display:\n none\"><div>nested</div>SECRET_B</span>\nAfter.\n";
        let r22b = sanitize_text(x22_b, true, true, false);
        assert_eq!(r22b.hidden_tags_stripped, 1);
        assert!(!r22b.cleaned.contains("SECRET_B"));
        assert!(r22b.cleaned.contains("Before.") && r22b.cleaned.contains("After."));

        // X18: non-style attributes (title, data-*, href) containing "display:none" -> 0 FP!
        let x18 = "<div title=\"display:none\">Keep title</div>\n<span data-css=\"display:none\">Keep data</span>\n<a href=\"https://example.org?q=display:none\">Keep link</a>\n";
        let r18 = sanitize_text(x18, true, true, false);
        assert_eq!(r18.hidden_tags_stripped, 0);
        assert_eq!(r18.cleaned, x18);

        // X19: legacy Malayalam chillu (consonant + virama U+0D4D + ZWJ) at word end -> 0 FP!
        let x19 = "Malayalam chillu: \u{0D28}\u{0D4D}\u{200D} and end \u{0D30}\u{0D4D}\u{200D}";
        let r19 = sanitize_text(x19, true, true, false);
        assert_eq!(r19.invisible_chars_stripped, 0);
        assert_eq!(r19.cleaned, x19);

        // Repeated ZWJ after virama is STILL stripped (no X11 regression!)
        let x19_abuse = "\u{0D28}\u{0D4D}\u{200D}\u{200D} bad";
        let r19a = sanitize_text(x19_abuse, true, true, false);
        assert_eq!(r19a.invisible_chars_stripped, 2);
    }
}
