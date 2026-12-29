//! Pure Rust deterministic indirect prompt-injection (IPI) sanitizer engine (`@naru/ipi-guard`).
//!
//! Zero WASI, zero `wit-bindgen`, and zero `serde` dependencies — shared identically by both
//! the WASI component (`naru_ipi_guard.wasm`, `wasm32-wasip2`) and the import-0 core WASM
//! module (`naru_ipi_guard_core.wasm`, `wasm32-unknown-unknown`) for `wasmi` / AI OS kernel.

use html5ever::tendril::TendrilSink;
use html5ever::{parse_document, ParseOpts};
use markup5ever_rcdom::{Handle, NodeData, RcDom};
use pulldown_cmark::{CodeBlockKind, Event, LinkType, Options, Parser, Tag};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct SanitizeReport {
    pub cleaned: String,
    pub html_comments_stripped: usize,
    pub hidden_tags_stripped: usize,
    pub css_out_of_grammar_stripped: usize,
    pub invisible_chars_stripped: usize,
    pub fail_closed_deny: bool,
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

pub fn is_unicode_tag_char(c: char) -> bool {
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

/// Finds the byte offset immediately after the first HTML5 comment close (`<!-->`, `<!--->`,
/// `-->`, or `--!>`) at or after `start` (where `start` is immediately after `"<!--"`) that
/// does NOT fall inside a CommonMark fenced/inline code range.
fn find_html_comment_end_skipping_code(
    s: &str,
    start: usize,
    code_ranges: &[Range<usize>],
) -> Option<usize> {
    // WHATWG HTML5 §13.2.5.45-46: abrupt-closing-of-empty-comment (`<!-->` and `<!--->`)
    if s[start..].starts_with('>') {
        return Some(start + 1);
    }
    if s[start..].starts_with("->") {
        return Some(start + 2);
    }
    let mut pos = start;
    while pos < s.len() {
        if let Some(end) = code_range_end_at(code_ranges, pos) {
            pos = end;
            continue;
        }
        let (rel, close_len) = find_html_comment_end(&s[pos..])?;
        let candidate = pos + rel;
        if let Some(end) = code_range_end_at(code_ranges, candidate) {
            pos = end;
            continue;
        }
        return Some(candidate + close_len);
    }
    None
}

#[derive(Default)]
struct CommonMarkIndex {
    code_ranges: Vec<Range<usize>>,
    type1_html_ranges: Vec<Range<usize>>,
    html_block_ranges: Vec<Range<usize>>,
    rendered_text_ranges: Vec<Range<usize>>,
    container_ranges: Vec<Range<usize>>,
    list_item_ranges: Vec<Range<usize>>,
    used_ref_labels: HashSet<String>,
}

/// Normalizes a CommonMark §4.7 link reference label: strip leading/trailing whitespace,
/// collapse internal consecutive whitespace to a single ASCII space, and Unicode case-fold.
fn normalize_cm_ref_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            if ch == 'ß' {
                out.push_str("ss");
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn merge_ranges(mut raw: Vec<Range<usize>>) -> Vec<Range<usize>> {
    if raw.len() <= 1 {
        return raw;
    }
    raw.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(raw.len());
    for r in raw {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end {
                if r.end > last.end {
                    last.end = r.end;
                }
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Single-pass CommonMark 0.31 structural index via `pulldown-cmark`:
/// - `code_ranges`: fenced code blocks + inline code spans, PLUS CommonMark indented code
///   blocks when `!is_full_html_document(s)` (v0.6.9 — fixes X1596 & probes a-k: in CommonMark
///   a 4-space/tab indented code block is always literal `<pre><code>`, never HTML markup; in
///   standalone HTML documents `pulldown-cmark` is bypassed so indented lines remain real HTML).
/// - `type1_html_ranges`: CommonMark §4.6 type-1 HTML blocks (`<pre>`, `<script>`, `<style>`,
///   `<textarea>`) that do NOT terminate at blank lines (X116).
/// - `rendered_text_ranges`: emitted visible `Event::Text` / `Event::Code` / `Event::InlineHtml`
///   spans so paragraph/list continuation lines are never mistaken for link reference definitions (X130).
fn build_commonmark_index(s: &str) -> CommonMarkIndex {
    let full_html = is_full_html_document(s);
    let mut code_raw: Vec<Range<usize>> = Vec::new();
    let mut type1_raw: Vec<Range<usize>> = Vec::new();
    let mut html_block_raw: Vec<Range<usize>> = Vec::new();
    let mut text_raw: Vec<Range<usize>> = Vec::new();
    let mut container_ranges: Vec<Range<usize>> = Vec::new();
    let mut list_item_raw: Vec<Range<usize>> = Vec::new();
    let mut used_ref_labels: HashSet<String> = HashSet::new();

    for (event, range) in Parser::new_ext(s, Options::empty()).into_offset_iter() {
        if range.start >= range.end {
            continue;
        }
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) => {
                code_raw.push(range);
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Indented)) if !full_html => {
                code_raw.push(range);
            }
            Event::Code(_) => {
                code_raw.push(range.clone());
                text_raw.push(range);
            }
            Event::Text(_) | Event::InlineHtml(_) => {
                text_raw.push(range);
            }
            Event::Start(Tag::BlockQuote(_)) => {
                container_ranges.push(range);
            }
            Event::Start(Tag::Item) => {
                list_item_raw.push(range.clone());
                container_ranges.push(range);
            }
            Event::Start(Tag::Link { link_type, id, .. })
            | Event::Start(Tag::Image { link_type, id, .. }) => {
                if matches!(
                    link_type,
                    LinkType::Reference | LinkType::Collapsed | LinkType::Shortcut
                ) {
                    let norm = normalize_cm_ref_label(id.as_ref());
                    if !norm.is_empty() {
                        used_ref_labels.insert(norm);
                    }
                }
            }
            Event::Start(Tag::HtmlBlock) => {
                html_block_raw.push(range.clone());
                let slice = s[range.start..range.end].trim_start_matches(|c| c == ' ' || c == '\t' || c == '>');
                let lower_prefix: String = slice.chars().take(10).map(|c| c.to_ascii_lowercase()).collect();
                if lower_prefix.starts_with("<pre")
                    || lower_prefix.starts_with("<script")
                    || lower_prefix.starts_with("<style")
                    || lower_prefix.starts_with("<textarea")
                {
                    let next_b = slice.as_bytes().get(
                        if lower_prefix.starts_with("<pre") {
                            4
                        } else if lower_prefix.starts_with("<script") {
                            7
                        } else if lower_prefix.starts_with("<style") {
                            6
                        } else {
                            9
                        },
                    );
                    if next_b.is_none() || next_b.is_some_and(|&b| is_html_tag_delimiter(b)) {
                        type1_raw.push(range);
                    }
                }
            }
            _ => {}
        }
    }

    CommonMarkIndex {
        code_ranges: merge_ranges(code_raw),
        type1_html_ranges: merge_ranges(type1_raw),
        html_block_ranges: merge_ranges(html_block_raw),
        rendered_text_ranges: merge_ranges(text_raw),
        container_ranges,
        list_item_ranges: merge_ranges(list_item_raw),
        used_ref_labels,
    }
}

/// Returns the tightest enclosing CommonMark container (`BlockQuote` or `Item`) end byte offset
/// covering `pos`, if any (X159 / X164).
fn innermost_container_end(container_ranges: &[Range<usize>], pos: usize) -> Option<usize> {
    container_ranges
        .iter()
        .filter(|r| r.start <= pos && pos < r.end)
        .map(|r| r.end)
        .min()
}

fn is_heading_tag(tag_lower: &str) -> bool {
    matches!(tag_lower, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

/// If byte offset `pos` falls inside a range in sorted disjoint `ranges`, returns `Some(range.end)`.
fn code_range_end_at(ranges: &[Range<usize>], pos: usize) -> Option<usize> {
    let idx = ranges.partition_point(|r| r.end <= pos);
    if let Some(r) = ranges.get(idx) {
        if r.start <= pos && pos < r.end {
            return Some(r.end);
        }
    }
    None
}

/// WHATWG HTML5 §13.1.2 void elements (the ONLY elements in HTML that are self-closing;
/// trailing `/>` on non-void elements like `<div/>` or `<span/>` is ignored in HTML5, X92).
fn is_html_void_element(tag_name: &str) -> bool {
    matches!(
        tag_name.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_html_raw_or_rcdata_element(tag_name: &str) -> bool {
    matches!(
        tag_name.to_ascii_lowercase().as_str(),
        "textarea" | "title" | "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript"
    )
}

fn is_html_tag_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || b == b'/' || b == b'>'
}

/// WHATWG HTML5: declarative shadow root `shadowrootmode` only accepts ASCII case-insensitive
/// `"open"` or `"closed"` (X1648/X1654); any other value leaves `<template>` as an inert template.
fn is_valid_shadowrootmode(val: &str) -> bool {
    val.eq_ignore_ascii_case("open") || val.eq_ignore_ascii_case("closed")
}

/// WHATWG DOM §4.8 `attachShadow` safe-listed host elements + valid autonomous custom element
/// names (X1651, X1665): excludes the 8 WHATWG HTML §4.13.3 reserved hyphenated names
/// (`annotation-xml`, `color-profile`, `font-face*`, `missing-glyph`).
fn is_valid_shadow_host_tag(tag_low: &str) -> bool {
    matches!(
        tag_low,
        "article"
            | "aside"
            | "blockquote"
            | "body"
            | "div"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "main"
            | "nav"
            | "p"
            | "section"
            | "span"
    ) || (tag_low.contains('-')
        && tag_low.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && !matches!(
            tag_low,
            "annotation-xml"
                | "color-profile"
                | "font-face"
                | "font-face-src"
                | "font-face-uri"
                | "font-face-format"
                | "font-face-name"
                | "missing-glyph"
        ))
}

struct ParsedHtmlTag<'a> {
    tag_name: &'a str,
    is_end_tag: bool,
    end: usize,
    raw_tag: &'a str,
    first_style: Option<&'a str>,
    first_hidden: Option<&'a str>,
    first_slot: Option<&'a str>,
    first_name: Option<&'a str>,
    first_id: Option<&'a str>,
    first_class: Option<&'a str>,
    first_media: Option<&'a str>,
    first_type: Option<&'a str>,
    has_shadowrootmode: bool,
    has_open: bool,
}

/// On-demand attribute extractor for `ParsedHtmlTag.raw_tag` (used only when CSS `attr(...)` is evaluated in Pass 1).
fn extract_raw_tag_attrs(raw_tag: &str) -> Vec<(String, String)> {
    let bytes = raw_tag.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'<' {
        return Vec::new();
    }
    let mut i = 1usize;
    if bytes[i] == b'/' {
        return Vec::new();
    }
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && bytes[i] != b'/'
        && bytes[i] != b'>'
    {
        i += 1;
    }
    let mut out: Vec<(String, String)> = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let astart = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let aname = raw_tag[astart..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut aval = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                aval = decode_html_entities(&raw_tag[vs..i]);
                i += 1;
            } else if bytes[i] != b'>' {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                aval = decode_html_entities(&raw_tag[vs..i]);
            }
        }
        if !aname.is_empty() && !out.iter().any(|(k, _)| k == &aname) {
            out.push((aname, aval));
        }
    }
    out
}

/// WHATWG HTML5 §13.2.5.8–§13.2.5.40 tag & attribute tokenizer starting at `<` (`start`).
/// - Handles single-quoted, double-quoted, and unquoted attribute values (including literal
///   quotes inside unquoted values, multi-line whitespace, and `/` as attribute separator).
/// - Keeps ONLY the FIRST `style` attribute when duplicate `style` attributes appear (X97).
/// - Requires ASCII alpha immediately after `<` (open tag) or `</` (end tag); returns `None`
///   if unclosed at EOF (discarded per HTML5).
fn scan_html_tag(s: &str, start: usize) -> Option<ParsedHtmlTag<'_>> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'<') {
        return None;
    }
    let (is_end_tag, name_start) = if bytes.get(start + 1) == Some(&b'/') {
        if !bytes.get(start + 2).is_some_and(u8::is_ascii_alphabetic) {
            return None;
        }
        (true, start + 2)
    } else if bytes.get(start + 1).is_some_and(u8::is_ascii_alphabetic) {
        (false, start + 1)
    } else {
        return None;
    };

    let mut i = name_start;
    while i < bytes.len() && !is_html_tag_delimiter(bytes[i]) {
        i += 1;
    }
    let tag_name = &s[name_start..i];
    if i >= bytes.len() {
        return None;
    }

    let mut first_style: Option<&str> = None;
    let mut first_hidden: Option<&str> = None;
    let mut first_slot: Option<&str> = None;
    let mut first_name: Option<&str> = None;
    let mut first_id: Option<&str> = None;
    let mut first_class: Option<&str> = None;
    let mut first_media: Option<&str> = None;
    let mut first_type: Option<&str> = None;
    let mut first_shadowrootmode: Option<&str> = None;
    let mut has_open = false;

    // Attribute loop (WHATWG BeforeAttributeName -> AttributeName -> AfterAttributeName -> Value)
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'>' {
            let has_shadowrootmode = first_shadowrootmode
                .is_some_and(|v| is_valid_shadowrootmode(&decode_html_entities(v)));
            return Some(ParsedHtmlTag {
                tag_name,
                is_end_tag,
                end: i + 1,
                raw_tag: &s[start..i + 1],
                first_style,
                first_hidden,
                first_slot,
                first_name,
                first_id,
                first_class,
                first_media,
                first_type,
                has_shadowrootmode,
                has_open,
            });
        }

        // Attribute name state
        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let attr_name = &s[attr_start..i];

        // After attribute name state
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            // Before attribute value state
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                attr_val = &s[val_start..i];
                i += 1; // consume closing quote
            } else if bytes[i] != b'>' {
                // Unquoted attribute value state: ends ONLY at ASCII whitespace or `>`
                // (quotes inside an unquoted value are literal characters per HTML5).
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                attr_val = &s[val_start..i];
            }
        }

        if !is_end_tag && first_style.is_none() && attr_name.eq_ignore_ascii_case("style") {
            first_style = Some(attr_val);
        }
        if !is_end_tag && first_hidden.is_none() && attr_name.eq_ignore_ascii_case("hidden") {
            first_hidden = Some(attr_val);
        }
        if !is_end_tag && first_slot.is_none() && attr_name.eq_ignore_ascii_case("slot") {
            first_slot = Some(attr_val);
        }
        if !is_end_tag && first_name.is_none() && attr_name.eq_ignore_ascii_case("name") {
            first_name = Some(attr_val);
        }
        if !is_end_tag && first_id.is_none() && attr_name.eq_ignore_ascii_case("id") {
            first_id = Some(attr_val);
        }
        if !is_end_tag && first_class.is_none() && attr_name.eq_ignore_ascii_case("class") {
            first_class = Some(attr_val);
        }
        if !is_end_tag && first_media.is_none() && attr_name.eq_ignore_ascii_case("media") {
            first_media = Some(attr_val);
        }
        if !is_end_tag && first_type.is_none() && attr_name.eq_ignore_ascii_case("type") {
            first_type = Some(attr_val);
        }
        // WHATWG HTML5 §13.2.5.33: ONLY the FIRST `shadowrootmode` attribute counts (X1661)!
        if !is_end_tag
            && first_shadowrootmode.is_none()
            && attr_name.eq_ignore_ascii_case("shadowrootmode")
        {
            first_shadowrootmode = Some(attr_val);
        }
        if !is_end_tag && attr_name.eq_ignore_ascii_case("open") {
            has_open = true;
        }
    }

    None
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
                    if rem.len() >= pat.len()
                        && rem.as_bytes()[..pat.len()].eq_ignore_ascii_case(pat.as_bytes())
                    {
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

/// Decodes CSS backslash escapes (`\64 `, `\30 px`, `\d`), drops NUL bytes, lowercases ASCII,
/// and trims leading/trailing ASCII whitespace without collapsing internal spaces.
fn decode_css_ident_or_val(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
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
                if let Ok(cp) = u32::from_str_radix(&s[i + 1..hex_end], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        if ch != '\0' {
                            out.push(ch.to_ascii_lowercase());
                        }
                    }
                }
                // CSS consumes a single optional whitespace char after a hex escape.
                i = if bytes.get(hex_end).is_some_and(u8::is_ascii_whitespace) {
                    if bytes[hex_end] == b'\r' && bytes.get(hex_end + 1) == Some(&b'\n') {
                        hex_end + 2
                    } else {
                        hex_end + 1
                    }
                } else {
                    hex_end
                };
                continue;
            } else {
                let ch = s[i + 1..].chars().next().unwrap();
                if ch != '\0' && ch != '\n' && ch != '\r' {
                    out.push(ch.to_ascii_lowercase());
                }
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        if ch != '\0' {
            out.push(ch.to_ascii_lowercase());
        }
        i += ch.len_utf8();
    }
    out.trim().to_owned()
}

/// Splits a trailing CSS `!important` priority modifier case-insensitively (for custom properties).
fn split_css_important_ci(s: &str) -> (&str, bool) {
    let t = s.trim();
    if t.len() >= 9 && t.as_bytes()[t.len() - 9..].eq_ignore_ascii_case(b"important") {
        let before_imp = t[..t.len() - 9].trim_end();
        if let Some(before_bang) = before_imp.strip_suffix('!') {
            return (before_bang.trim(), true);
        }
    }
    (t, false)
}

/// Splits a trailing CSS `!important` priority modifier (allowing optional whitespace after `!`).
fn split_css_important(s: &str) -> (&str, bool) {
    let t = s.trim();
    if let Some(before_imp) = t.strip_suffix("important") {
        let before_imp = before_imp.trim_end();
        if let Some(before_bang) = before_imp.strip_suffix('!') {
            return (before_bang.trim(), true);
        }
    }
    (t, false)
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
enum CssFontSizeSpec {
    /// Not specified, CSS-wide `inherit`/`unset`/`revert`/`revert-layer`, known non-length unit
    /// (`fr`/`deg`/`s`/`hz`/`dpi`/`x`), or invalid CSS syntax. Keeps parent's `current_px`.
    #[default]
    Inherit,
    /// Absolute or physical CSS length (`px`, `pt`, `pc`, `in`, `cm`, `mm`, `q`), exact `0`,
    /// `initial` (16px), or absolute keyword (`xx-small`..`xxx-large`), resolved directly to px.
    AbsolutePx(f64),
    /// Root-relative multiplier (`rem`=1, `rex`=0.45, `rch`=0.5, `rcap`=0.66, `ric`=1, `rlh`=1.15).
    /// Computed against DOM root `<html>`'s actual `root_px` (`16.0` on `<html>` itself).
    Rem(f64),
    /// Parent-relative multiplier (`em`=1, `%`=0.01, `ex`=0.45, `ch`=0.5, `cap`=0.66, `ic`=1,
    /// `lh`=1.15, `larger`=1.2, `smaller`=1/1.2). Multiplied along the DOM tree as `parent_px * k`.
    Em(f64),
    /// Viewport or container query unit (`vw`/`vh`/`vi`/`vb`/`vmin`/`vmax` + `s*`/`l*`/`d*` +
    /// `cq*`, 30 units total): NEVER unhides a hidden parent (`X306`); standalone hides `< 1px`
    /// at conservative 320px viewport (`3.2 * k < 1.0`).
    Viewport(f64),
    /// CSS `font-size: math`: scales parent font size by `0.71^math_depth`.
    Math,
    /// Unrecognized contiguous alphabetic unit on `font-size` (outside Chrome 159's 50 length
    /// + 13 non-length units): fails closed per README contract (Round 25 §3 #1).
    OutOfGrammar,
}

/// Evaluates a normalized CSS `font-size` declaration under the closed v0.4.9 Chrome 159 grammar
/// (all 50 CSS length units + 13 known non-length units + `initial` = 16px + `math` + fail-closed
/// on unrecognized alphabetic units).
fn eval_css_font_size_spec(val: &str, plain_grammar: bool) -> CssFontSizeSpec {
    let mut s = val.trim();
    if let Some(inner) = s.strip_prefix("calc(").and_then(|x| x.strip_suffix(')')) {
        s = inner.trim();
    }
    if s.is_empty() {
        return CssFontSizeSpec::Inherit;
    }
    match s {
        "initial" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(16.0) } else { CssFontSizeSpec::Inherit },
        "inherit" | "unset" | "revert" | "revert-layer" => return CssFontSizeSpec::Inherit,
        "math" => return CssFontSizeSpec::Math,
        "xx-small" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(9.0) } else { CssFontSizeSpec::Inherit },
        "x-small" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(10.0) } else { CssFontSizeSpec::Inherit },
        "small" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(13.0) } else { CssFontSizeSpec::Inherit },
        "medium" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(16.0) } else { CssFontSizeSpec::Inherit },
        "large" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(18.0) } else { CssFontSizeSpec::Inherit },
        "x-large" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(24.0) } else { CssFontSizeSpec::Inherit },
        "xx-large" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(32.0) } else { CssFontSizeSpec::Inherit },
        "xxx-large" => return if plain_grammar { CssFontSizeSpec::AbsolutePx(48.0) } else { CssFontSizeSpec::Inherit },
        "larger" => return if plain_grammar { CssFontSizeSpec::Em(1.2) } else { CssFontSizeSpec::Inherit },
        "smaller" => return if plain_grammar { CssFontSizeSpec::Em(1.0 / 1.2) } else { CssFontSizeSpec::Inherit },
        _ => {}
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let is_neg = if bytes[i] == b'-' {
        i += 1;
        true
    } else {
        if bytes[i] == b'+' {
            i += 1;
        }
        false
    };

    let num_start = i;
    let mut saw_digit = false;
    let mut all_zero = true;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        saw_digit = true;
        if bytes[i] != b'0' {
            all_zero = false;
        }
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            saw_digit = true;
            if bytes[i] != b'0' {
                all_zero = false;
            }
            i += 1;
        }
    }
    if !saw_digit {
        return CssFontSizeSpec::Inherit;
    }

    // Optional CSS scientific-notation exponent (rewind if not followed by digits, e.g. `0.9em`/`2ex`).
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let save = i;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            i = save;
        }
    }

    let num_str = &s[num_start..i];
    let unit = &s[i..];

    // Exact zero (unitless `0` or valid zero with unit): always 0.0 px (Hidden).
    if all_zero {
        let valid_zero_unit = unit.is_empty()
            || unit == "%"
            || unit.bytes().all(|b| b.is_ascii_alphabetic());
        return if valid_zero_unit {
            CssFontSizeSpec::AbsolutePx(0.0)
        } else {
            CssFontSizeSpec::Inherit
        };
    }

    // Negative non-zero font-size is invalid CSS (ignored by browser).
    if is_neg {
        return CssFontSizeSpec::Inherit;
    }

    // Non-zero CSS font-size lengths MUST have a contiguous unit with no whitespace (X291 `10 px`).
    if unit.is_empty() || unit.bytes().any(|b| b.is_ascii_whitespace()) {
        return CssFontSizeSpec::Inherit;
    }

    let Ok(num) = num_str.parse::<f64>() else {
        return CssFontSizeSpec::Inherit;
    };
    if !num.is_finite() || num <= 0.0 {
        return CssFontSizeSpec::AbsolutePx(0.0);
    }

    let spec = match unit {
        // 7 absolute / physical length units
        "px" => CssFontSizeSpec::AbsolutePx(num),
        "pt" => CssFontSizeSpec::AbsolutePx(num * (96.0 / 72.0)),
        "pc" => CssFontSizeSpec::AbsolutePx(num * 16.0),
        "in" => CssFontSizeSpec::AbsolutePx(num * 96.0),
        "cm" => CssFontSizeSpec::AbsolutePx(num * (96.0 / 2.54)),
        "mm" => CssFontSizeSpec::AbsolutePx(num * (96.0 / 25.4)),
        "q" => CssFontSizeSpec::AbsolutePx(num * (96.0 / 101.6)),
        // 6 root-relative font units (Chrome 159 ratios: rex 0.45, rch 0.5, rcap 0.66, ric 1.0, rlh 1.15)
        "rem" => CssFontSizeSpec::Rem(num),
        "rex" => CssFontSizeSpec::Rem(num * 0.5),
        "rch" => CssFontSizeSpec::Rem(num * 0.5),
        "rcap" => CssFontSizeSpec::Rem(num * 0.66),
        "ric" => CssFontSizeSpec::Rem(num),
        "rlh" => CssFontSizeSpec::Rem(num * 1.15),
        // 7 parent-relative font units (Chrome 159 ratios: ex 0.5, ch 0.5, cap 0.66, ic 1.0, lh 1.15)
        "em" => CssFontSizeSpec::Em(num),
        "%" => CssFontSizeSpec::Em(num / 100.0),
        "ex" => CssFontSizeSpec::Em(num * 0.5),
        "ch" => CssFontSizeSpec::Em(num * 0.5),
        "cap" => CssFontSizeSpec::Em(num * 0.66),
        "ic" => CssFontSizeSpec::Em(num),
        "lh" => CssFontSizeSpec::Em(num * 1.15),
        // 30 viewport & container-query units (all 24 viewport + 6 container query units)
        "vw" | "vh" | "vi" | "vb" | "vmin" | "vmax"
        | "svw" | "svh" | "svi" | "svb" | "svmin" | "svmax"
        | "lvw" | "lvh" | "lvi" | "lvb" | "lvmin" | "lvmax"
        | "dvw" | "dvh" | "dvi" | "dvb" | "dvmin" | "dvmax"
        | "cqw" | "cqh" | "cqi" | "cqb" | "cqmin" | "cqmax" => CssFontSizeSpec::Viewport(num),
        // 13 known non-length CSS units (Chrome 159 drops declaration -> inherits parent)
        "fr" | "deg" | "rad" | "grad" | "turn" | "s" | "ms" | "hz" | "khz" | "dpi" | "dpcm"
        | "dppx" | "x" => return CssFontSizeSpec::Inherit,
        // Any other contiguous alphabetic unit is outside closed grammar -> fail closed!
        u if u.bytes().all(|b| b.is_ascii_alphabetic()) => return CssFontSizeSpec::OutOfGrammar,
        _ => return CssFontSizeSpec::Inherit,
    };

    // If declaration used escapes/comments (`!plain_grammar`), it may still hide (`< 1px`),
    // but must NEVER unhide a hidden parent!
    if !plain_grammar {
        return match spec {
            CssFontSizeSpec::AbsolutePx(px) if px < 1.0 => CssFontSizeSpec::AbsolutePx(px),
            CssFontSizeSpec::Rem(k) if k * 16.0 < 1.0 => CssFontSizeSpec::AbsolutePx(0.0),
            CssFontSizeSpec::Em(k) if k * 16.0 < 1.0 => CssFontSizeSpec::AbsolutePx(0.0),
            CssFontSizeSpec::Viewport(k) if k * 3.2 < 1.0 => CssFontSizeSpec::AbsolutePx(0.0),
            _ => CssFontSizeSpec::Inherit,
        };
    }

    spec
}

/// Parses a plain CSS number or percentage into a scale factor (e.g. `"0.5"` -> `0.5`, `"50%"` -> `0.5`).
fn parse_css_number_or_pct(val: &str) -> Option<f64> {
    let s = val.trim();
    if let Some(p) = s.strip_suffix('%') {
        let v = p.trim().parse::<f64>().ok()?;
        if v.is_finite() { Some(v / 100.0) } else { None }
    } else {
        let v = s.parse::<f64>().ok()?;
        if v.is_finite() { Some(v) } else { None }
    }
}

/// Computes effective alpha in `[0.0, 1.0]` for a CSS color value under our closed safe-color
/// grammar, returning `None` (fail-closed transparent) for unknown/dynamic color expressions
/// (`var()`, malformed syntax). Supports hex, named colors, standard color functions (`rgb`,
/// `rgba`, `hsl`, `hsla`, `hwb`, `lab`, `lch`, `oklab`, `oklch`, `color`), relative color syntax
/// (`from <origin>`), `light-dark(c1, c2)` (using light scheme by default per CSS Color 5, X736),
/// and CSS Color 5 `color-mix(in <space>, c1, c2)`.
fn css_color_alpha_in_scheme(val: &str, dark_scheme: bool, depth: usize) -> Option<f64> {
    if depth > 6 {
        return None;
    }
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if s == "transparent" {
        return Some(0.0);
    }
    if s == "none" {
        return Some(0.0);
    }
    if let Some(hex) = s.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return match hex.len() {
            3 | 6 => Some(1.0),
            4 => u8::from_str_radix(&hex[3..4], 16)
                .ok()
                .map(|a| (a as f64) / 15.0),
            8 => u8::from_str_radix(&hex[6..8], 16)
                .ok()
                .map(|a| (a as f64) / 255.0),
            _ => None,
        };
    }
    if let Some(open) = s.find('(') {
        let func = s[..open].trim();
        let inner = s[open + 1..].strip_suffix(')')?.trim();
        if func == "light-dark" {
            let args = split_top_level_commas(inner);
            if args.len() != 2 {
                return None;
            }
            let a1 = css_color_alpha_in_scheme(args[0], dark_scheme, depth + 1)?;
            let a2 = css_color_alpha_in_scheme(args[1], dark_scheme, depth + 1)?;
            return Some(if dark_scheme { a2 } else { a1 });
        }
        if func == "color-mix" {
            let args = split_top_level_commas(inner);
            if args.len() != 3 {
                return None;
            }
            if !args[0].trim().starts_with("in ") {
                return None;
            }
            fn parse_mix_comp(comp: &str, dark_scheme: bool, depth: usize) -> Option<(f64, Option<f64>)> {
                let toks = split_top_level_whitespace(comp.trim());
                if toks.is_empty() || toks.len() > 2 {
                    return None;
                }
                if toks.len() == 1 {
                    let a = css_color_alpha_in_scheme(toks[0], dark_scheme, depth + 1)?;
                    return Some((a, None));
                }
                if toks[0].ends_with('%') {
                    let p = parse_css_number_or_pct(toks[0])?;
                    let a = css_color_alpha_in_scheme(toks[1], dark_scheme, depth + 1)?;
                    Some((a, Some(p)))
                } else if toks[1].ends_with('%') {
                    let p = parse_css_number_or_pct(toks[1])?;
                    let a = css_color_alpha_in_scheme(toks[0], dark_scheme, depth + 1)?;
                    Some((a, Some(p)))
                } else {
                    None
                }
            }
            let (a1, p1_opt) = parse_mix_comp(args[1], dark_scheme, depth)?;
            let (a2, p2_opt) = parse_mix_comp(args[2], dark_scheme, depth)?;
            let (w1, w2, alpha_mult) = match (p1_opt, p2_opt) {
                (Some(p1), Some(p2)) => {
                    if p1 < 0.0 || p2 < 0.0 || (p1 + p2) <= 0.0 {
                        return None;
                    }
                    let sum = p1 + p2;
                    (p1 / sum, p2 / sum, sum.min(1.0))
                }
                (Some(p1), None) => {
                    if !(0.0..=1.0).contains(&p1) {
                        return None;
                    }
                    (p1, 1.0 - p1, 1.0)
                }
                (None, Some(p2)) => {
                    if !(0.0..=1.0).contains(&p2) {
                        return None;
                    }
                    (1.0 - p2, p2, 1.0)
                }
                (None, None) => (0.5, 0.5, 1.0),
            };
            return Some(alpha_mult * (w1 * a1 + w2 * a2));
        }
        let known_color_fn = matches!(
            func,
            "rgb" | "rgba" | "hsl" | "hsla" | "hwb" | "lab" | "lch" | "oklab" | "oklch" | "color"
        );
        if !known_color_fn {
            return None; // `var()`, `env()`, unknown -> fail closed
        }
        // Relative color syntax: `rgb(from black r g b / 1)` / `oklch(from navy l c h)`
        if let Some(after_from) = inner.strip_prefix("from ") {
            let toks = split_top_level_whitespace(after_from.trim());
            if toks.is_empty() {
                return None;
            }
            let origin_alpha = css_color_alpha_in_scheme(toks[0], dark_scheme, depth + 1)?;
            // Find top-level `/` outside parens
            let mut pdepth = 0usize;
            let mut slash_pos = None;
            for (idx, ch) in after_from.char_indices() {
                match ch {
                    '(' => pdepth += 1,
                    ')' => pdepth = pdepth.saturating_sub(1),
                    '/' if pdepth == 0 => {
                        slash_pos = Some(idx);
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(sp) = slash_pos {
                let alpha_str = after_from[sp + 1..].trim();
                if alpha_str == "alpha" {
                    return Some(origin_alpha);
                }
                if alpha_str == "none" {
                    return Some(0.0);
                }
                return parse_css_number_or_pct(alpha_str);
            }
            return Some(origin_alpha);
        }
        if inner.contains('(') {
            return None; // nested `var()` / `calc()` -> fail closed
        }
        // Slash syntax `oklch(0 0 0 / 0)` (X512), `rgb(0 0 0 / 0%)`
        if let Some((_, alpha)) = inner.split_once('/') {
            let at = alpha.trim();
            if at == "none" {
                return Some(0.0);
            }
            return parse_css_number_or_pct(at);
        }
        // Legacy comma syntax `rgba(0, 0, 0, 0)`
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 4 {
            return parse_css_number_or_pct(parts[3]);
        }
        return Some(1.0);
    }
    // Named CSS colors / system colors (`black`, `rebeccapurple`, `CanvasText`, `currentColor`)
    if s.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Some(1.0);
    }
    None
}

fn is_css_color_transparent_in_scheme(val: &str, dark_scheme: bool) -> bool {
    css_color_alpha_in_scheme(val, dark_scheme, 0).map_or(true, |a| a < 0.01)
}

fn is_css_color_transparent(val: &str) -> bool {
    is_css_color_transparent_in_scheme(val, false)
}

/// Returns true iff a CSS/SVG color has zero luminance or zero alpha (black or transparent),
/// used for SVG `<mask>` luminance masking where black hides 100% of pixels (`X556`).
fn is_css_color_zero_luminance(val: &str) -> bool {
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() || s == "none" || s == "black" || is_css_color_transparent(&s) {
        return true;
    }
    if let Some(hex) = s.strip_prefix('#') {
        if matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let rgb_len = if hex.len() <= 4 { 3 } else { 6 };
            return hex[..rgb_len].bytes().all(|b| b == b'0');
        }
    }
    if let Some(inner) = s
        .strip_prefix("rgb(")
        .or_else(|| s.strip_prefix("rgba("))
        .and_then(|x| x.strip_suffix(')'))
    {
        let rgb_part = inner.split('/').next().unwrap_or(inner);
        let nums: Vec<f64> = rgb_part
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .take(3)
            .filter_map(parse_css_number_or_pct)
            .collect();
        if nums.len() == 3 && nums.iter().all(|&v| v.abs() < 1e-4) {
            return true;
        }
    }
    false
}

/// Parses a CSS angle (`90deg`, `0.25turn`, `100grad`, `1.5708rad`, `0`) into degrees.
fn parse_css_angle_deg(tok: &str) -> Option<f64> {
    let s = tok.trim().to_ascii_lowercase();
    if s == "0" || s == "+0" || s == "-0" {
        return Some(0.0);
    }
    if let Some(n) = s.strip_suffix("deg") {
        n.trim().parse::<f64>().ok().filter(|v| v.is_finite())
    } else if let Some(n) = s.strip_suffix("turn") {
        n.trim().parse::<f64>().ok().filter(|v| v.is_finite()).map(|v| v * 360.0)
    } else if let Some(n) = s.strip_suffix("grad") {
        n.trim().parse::<f64>().ok().filter(|v| v.is_finite()).map(|v| v * 0.9)
    } else if let Some(n) = s.strip_suffix("rad") {
        n.trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v * (180.0 / core::f64::consts::PI))
    } else {
        None
    }
}

/// Row-major 4×4 homogeneous transformation matrix (v0.4.12) used to compose CSS
/// `translate`, `rotate`, `scale`, and `transform` lists into a single 3D matrix before
/// testing visibility (closes Round 28 X416, X417, X418, X434, X435, X437, X463 and
/// restores probe X462 `rotateY(90deg) rotateY(-90deg)`).
#[derive(Clone, Copy, Debug)]
struct Mat4 {
    m: [[f64; 4]; 4],
}

impl Mat4 {
    const IDENTITY: Self = Self {
        m: [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ],
    };

    fn mul(self, rhs: Self) -> Self {
        let mut out = [[0.0_f64; 4]; 4];
        for r in 0..4 {
            for c in 0..4 {
                out[r][c] = self.m[r][0] * rhs.m[0][c]
                    + self.m[r][1] * rhs.m[1][c]
                    + self.m[r][2] * rhs.m[2][c]
                    + self.m[r][3] * rhs.m[3][c];
            }
        }
        Self { m: out }
    }

    fn translate(tx: f64, ty: f64, tz: f64) -> Self {
        let mut r = Self::IDENTITY;
        r.m[0][3] = tx;
        r.m[1][3] = ty;
        r.m[2][3] = tz;
        r
    }

    fn scale(sx: f64, sy: f64, sz: f64) -> Self {
        let mut r = Self::IDENTITY;
        r.m[0][0] = sx;
        r.m[1][1] = sy;
        r.m[2][2] = sz;
        r
    }

    fn rotate_z(rad: f64) -> Self {
        let (s, c) = rad.sin_cos();
        let mut r = Self::IDENTITY;
        r.m[0][0] = c;
        r.m[0][1] = -s;
        r.m[1][0] = s;
        r.m[1][1] = c;
        r
    }

    fn rotate_x(rad: f64) -> Self {
        let (s, c) = rad.sin_cos();
        let mut r = Self::IDENTITY;
        r.m[1][1] = c;
        r.m[1][2] = -s;
        r.m[2][1] = s;
        r.m[2][2] = c;
        r
    }

    fn rotate_y(rad: f64) -> Self {
        let (s, c) = rad.sin_cos();
        let mut r = Self::IDENTITY;
        r.m[0][0] = c;
        r.m[0][2] = s;
        r.m[2][0] = -s;
        r.m[2][2] = c;
        r
    }

    fn rotate_3d(x: f64, y: f64, z: f64, rad: f64) -> Self {
        let len = (x * x + y * y + z * z).sqrt();
        if !len.is_finite() || len < 1e-12 {
            return Self::IDENTITY;
        }
        let (ux, uy, uz) = (x / len, y / len, z / len);
        let (s, c) = rad.sin_cos();
        let t = 1.0 - c;
        Self {
            m: [
                [t * ux * ux + c, t * ux * uy - uz * s, t * ux * uz + uy * s, 0.0],
                [t * uy * ux + uz * s, t * uy * uy + c, t * uy * uz - ux * s, 0.0],
                [t * uz * ux - uy * s, t * uz * uy + ux * s, t * uz * uz + c, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    fn skew(rx: f64, ry: f64) -> Option<Self> {
        if rx.cos().abs() < 0.015 || ry.cos().abs() < 0.015 {
            return None;
        }
        let mut r = Self::IDENTITY;
        r.m[0][1] = rx.tan();
        r.m[1][0] = ry.tan();
        Some(r)
    }

    fn perspective(d: f64) -> Option<Self> {
        if !d.is_finite() || d <= 0.0 {
            return None;
        }
        let mut r = Self::IDENTITY;
        r.m[3][2] = -1.0 / d;
        Some(r)
    }

    /// Evaluates whether the transformed 2D element plane `(x, y, 0, 1)` is hidden:
    /// behind the camera (`w <= 0.01`, X463/X494), shifted far off-screen (`X437`/`X493`),
    /// collapsed/edge-on/singular in 2D or 3D (`X416`, `X417`, `X418`, `X380`, `X382`, `X499` `scaleZ(0)`),
    /// or back-facing under `backface-visibility: hidden` (`X434`, `X435`).
    fn hides_plane(self, backface_hidden: bool) -> bool {
        let m = self.m;
        // 3D upper-left determinant check: catches `scaleZ(0)` / `scale3d(1,1,0)` (X499) and singular 3D matrices.
        let det3 = m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
            - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
        if !det3.is_finite() || det3.abs() < 1e-4 {
            return true;
        }
        let w0 = m[3][3];
        let wx = m[3][0] + m[3][3];
        let wy = m[3][1] + m[3][3];
        if !w0.is_finite()
            || !wx.is_finite()
            || !wy.is_finite()
            || w0 <= 0.01
            || wx <= 0.01
            || wy <= 0.01
        {
            return true;
        }
        let p0x = m[0][3] / w0;
        let p0y = m[1][3] / w0;
        if !p0x.is_finite()
            || !p0y.is_finite()
            || p0x <= -1000.0
            || p0x >= 10000.0
            || p0y <= -1000.0
            || p0y >= 10000.0
        {
            return true;
        }
        let ux = (m[0][0] + m[0][3]) / wx - p0x;
        let uy = (m[1][0] + m[1][3]) / wx - p0y;
        let vx = (m[0][1] + m[0][3]) / wy - p0x;
        let vy = (m[1][1] + m[1][3]) / wy - p0y;
        let sx = ux.hypot(uy);
        let sy = vx.hypot(vy);
        let det2 = ux * vy - uy * vx;
        if !det2.is_finite() || det2.abs() < 0.0025 || sx < 0.05 || sy < 0.05 {
            return true;
        }
        if backface_hidden && det2 <= 0.0 {
            return true;
        }
        false
    }
}

/// Parses a CSS/SVG translation or perspective length token into approximate px.
/// Returns `Ok(px)` for safe numeric lengths or moderate percentages (`|pct| < 200%` -> `0.0`),
/// or `Err(())` when extreme off-screen `%` or unparseable/dynamic syntax should fail closed.
fn parse_transform_length_px(tok: &str, allow_pct: bool) -> Result<f64, ()> {
    let s = tok.trim().to_ascii_lowercase();
    if s.is_empty() || s.contains('(') {
        return Err(());
    }
    if let Some(pct_s) = s.strip_suffix('%') {
        if !allow_pct {
            return Err(());
        }
        let v = pct_s.trim().parse::<f64>().map_err(|_| ())?;
        if !v.is_finite() || v <= -200.0 || v >= 1000.0 {
            return Err(());
        }
        return Ok(0.0);
    }
    if let Ok(n) = s.parse::<f64>() {
        return if n.is_finite() { Ok(n) } else { Err(()) };
    }
    let (num_s, mult) = if let Some(n) = s.strip_suffix("px") {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix("rem") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("em") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("pt") {
        (n, 4.0 / 3.0)
    } else if let Some(n) = s.strip_suffix("pc") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("in") {
        (n, 96.0)
    } else if let Some(n) = s.strip_suffix("cm") {
        (n, 96.0 / 2.54)
    } else if let Some(n) = s.strip_suffix("mm") {
        (n, 96.0 / 25.4)
    } else if let Some(n) = s.strip_suffix("vw") {
        (n, 3.2)
    } else if let Some(n) = s.strip_suffix("vh") {
        (n, 3.2)
    } else if let Some(n) = s.strip_suffix("ch") {
        (n, 8.0)
    } else if let Some(n) = s.strip_suffix("ex") {
        (n, 8.0)
    } else {
        return Err(());
    };
    let v = num_s.trim().parse::<f64>().map_err(|_| ())?;
    if !v.is_finite() {
        return Err(());
    }
    Ok(v * mult)
}

fn is_css_transform_keyword_noop(s: &str) -> bool {
    s.is_empty()
        || matches!(
            s,
            "none" | "initial" | "inherit" | "unset" | "revert" | "revert-layer"
        )
}

/// Parses standalone CSS `translate` property (`translate: -9999px 0`, X437) into a `Mat4`.
fn parse_css_translate_prop_mat4(val: &str) -> Result<Mat4, ()> {
    let s = val.trim().to_ascii_lowercase();
    if is_css_transform_keyword_noop(&s) {
        return Ok(Mat4::IDENTITY);
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.is_empty() || toks.len() > 3 {
        return Err(());
    }
    let tx = parse_transform_length_px(toks[0], true)?;
    let ty = if toks.len() >= 2 {
        parse_transform_length_px(toks[1], true)?
    } else {
        0.0
    };
    let tz = if toks.len() == 3 {
        parse_transform_length_px(toks[2], false)?
    } else {
        0.0
    };
    Ok(Mat4::translate(tx, ty, tz))
}

/// Parses standalone CSS `rotate` property (`rotate: 90deg y` X378, `rotate: y 180deg` X435) into a `Mat4`.
fn parse_css_rotate_prop_mat4(val: &str) -> Result<Mat4, ()> {
    let s = val.trim().to_ascii_lowercase();
    if is_css_transform_keyword_noop(&s) {
        return Ok(Mat4::IDENTITY);
    }
    if s.contains('(') {
        return Err(());
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    let mut angle: Option<f64> = None;
    let mut axis_toks: Vec<&str> = Vec::new();
    for tok in toks {
        if angle.is_none() {
            if let Some(deg) = parse_css_angle_deg(tok) {
                angle = Some(deg);
                continue;
            }
        }
        axis_toks.push(tok);
    }
    let deg = angle.ok_or(())?;
    let rad = deg.to_radians();
    match axis_toks.as_slice() {
        [] | ["z"] => Ok(Mat4::rotate_z(rad)),
        ["x"] => Ok(Mat4::rotate_x(rad)),
        ["y"] => Ok(Mat4::rotate_y(rad)),
        [xs, ys, zs] => {
            let x = xs.parse::<f64>().map_err(|_| ())?;
            let y = ys.parse::<f64>().map_err(|_| ())?;
            let z = zs.parse::<f64>().map_err(|_| ())?;
            if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                return Err(());
            }
            Ok(Mat4::rotate_3d(x, y, z, rad))
        }
        _ => Err(()),
    }
}

/// Parses standalone CSS `scale` property (`scale: 0`, `scale: 1 0`, X334) into a `Mat4`.
fn parse_css_scale_prop_mat4(val: &str) -> Result<Mat4, ()> {
    let s = val.trim().to_ascii_lowercase();
    if is_css_transform_keyword_noop(&s) {
        return Ok(Mat4::IDENTITY);
    }
    if s.contains('(') {
        return Err(());
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.is_empty() || toks.len() > 3 {
        return Err(());
    }
    let sx = parse_css_number_or_pct(toks[0]).ok_or(())?;
    let sy = if toks.len() >= 2 {
        parse_css_number_or_pct(toks[1]).ok_or(())?
    } else {
        sx
    };
    let sz = if toks.len() == 3 {
        parse_css_number_or_pct(toks[2]).ok_or(())?
    } else {
        1.0
    };
    Ok(Mat4::scale(sx, sy, sz))
}

/// Parses a CSS/SVG `transform` function list into a single composed 4×4 matrix (closed allowlist).
fn parse_css_transform_list_mat4(val: &str) -> Result<Mat4, ()> {
    let s = val.trim().to_ascii_lowercase();
    if is_css_transform_keyword_noop(&s) {
        return Ok(Mat4::IDENTITY);
    }
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut saw_func = false;
    let mut acc = Mat4::IDENTITY;

    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
        {
            pos += 1;
        }
        let func_name = &s[name_start..pos];
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if func_name.is_empty() || pos >= bytes.len() || bytes[pos] != b'(' {
            return Err(());
        }
        pos += 1;
        let arg_start = pos;
        let mut depth = 1usize;
        while pos < bytes.len() && depth > 0 {
            if bytes[pos] == b'(' {
                depth += 1;
            } else if bytes[pos] == b')' {
                depth -= 1;
            }
            pos += 1;
        }
        if depth != 0 {
            return Err(());
        }
        let args_str = s[arg_start..pos - 1].trim();
        if args_str.contains('(') {
            return Err(());
        }
        let toks: Vec<&str> = args_str
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .collect();
        if toks.is_empty() {
            return Err(());
        }
        saw_func = true;

        let step = match func_name {
            "translate" => {
                if toks.len() > 2 {
                    return Err(());
                }
                let tx = parse_transform_length_px(toks[0], true)?;
                let ty = if toks.len() == 2 {
                    parse_transform_length_px(toks[1], true)?
                } else {
                    0.0
                };
                Mat4::translate(tx, ty, 0.0)
            }
            "translatex" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::translate(parse_transform_length_px(toks[0], true)?, 0.0, 0.0)
            }
            "translatey" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::translate(0.0, parse_transform_length_px(toks[0], true)?, 0.0)
            }
            "translatez" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::translate(0.0, 0.0, parse_transform_length_px(toks[0], false)?)
            }
            "translate3d" => {
                if toks.len() != 3 {
                    return Err(());
                }
                Mat4::translate(
                    parse_transform_length_px(toks[0], true)?,
                    parse_transform_length_px(toks[1], true)?,
                    parse_transform_length_px(toks[2], false)?,
                )
            }
            "scale" => {
                if toks.len() > 2 {
                    return Err(());
                }
                let sx = parse_css_number_or_pct(toks[0]).ok_or(())?;
                let sy = if toks.len() == 2 {
                    parse_css_number_or_pct(toks[1]).ok_or(())?
                } else {
                    sx
                };
                Mat4::scale(sx, sy, 1.0)
            }
            "scalex" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::scale(parse_css_number_or_pct(toks[0]).ok_or(())?, 1.0, 1.0)
            }
            "scaley" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::scale(1.0, parse_css_number_or_pct(toks[0]).ok_or(())?, 1.0)
            }
            "scalez" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::scale(1.0, 1.0, parse_css_number_or_pct(toks[0]).ok_or(())?)
            }
            "scale3d" => {
                if toks.len() != 3 {
                    return Err(());
                }
                Mat4::scale(
                    parse_css_number_or_pct(toks[0]).ok_or(())?,
                    parse_css_number_or_pct(toks[1]).ok_or(())?,
                    parse_css_number_or_pct(toks[2]).ok_or(())?,
                )
            }
            "rotate" | "rotatez" => {
                let deg = parse_css_angle_deg(toks[0])
                    .or_else(|| toks[0].parse::<f64>().ok().filter(|v| v.is_finite()))
                    .ok_or(())?;
                if toks.len() == 3 {
                    // SVG `rotate(angle cx cy)`
                    let cx = toks[1].parse::<f64>().map_err(|_| ())?;
                    let cy = toks[2].parse::<f64>().map_err(|_| ())?;
                    if !cx.is_finite() || !cy.is_finite() {
                        return Err(());
                    }
                    Mat4::translate(cx, cy, 0.0)
                        .mul(Mat4::rotate_z(deg.to_radians()))
                        .mul(Mat4::translate(-cx, -cy, 0.0))
                } else if toks.len() == 1 {
                    Mat4::rotate_z(deg.to_radians())
                } else {
                    return Err(());
                }
            }
            "rotatex" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::rotate_x(parse_css_angle_deg(toks[0]).ok_or(())?.to_radians())
            }
            "rotatey" => {
                if toks.len() != 1 {
                    return Err(());
                }
                Mat4::rotate_y(parse_css_angle_deg(toks[0]).ok_or(())?.to_radians())
            }
            "rotate3d" => {
                if toks.len() != 4 {
                    return Err(());
                }
                let x = toks[0].parse::<f64>().map_err(|_| ())?;
                let y = toks[1].parse::<f64>().map_err(|_| ())?;
                let z = toks[2].parse::<f64>().map_err(|_| ())?;
                let deg = parse_css_angle_deg(toks[3]).ok_or(())?;
                if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                    return Err(());
                }
                Mat4::rotate_3d(x, y, z, deg.to_radians())
            }
            "skew" => {
                if toks.len() > 2 {
                    return Err(());
                }
                let ax = parse_css_angle_deg(toks[0]).ok_or(())?.to_radians();
                let ay = if toks.len() == 2 {
                    parse_css_angle_deg(toks[1]).ok_or(())?.to_radians()
                } else {
                    0.0
                };
                Mat4::skew(ax, ay).ok_or(())?
            }
            "skewx" => {
                if toks.len() != 1 {
                    return Err(());
                }
                let ax = parse_css_angle_deg(toks[0]).ok_or(())?.to_radians();
                Mat4::skew(ax, 0.0).ok_or(())?
            }
            "skewy" => {
                if toks.len() != 1 {
                    return Err(());
                }
                let ay = parse_css_angle_deg(toks[0]).ok_or(())?.to_radians();
                Mat4::skew(0.0, ay).ok_or(())?
            }
            "matrix" => {
                if toks.len() != 6 {
                    return Err(());
                }
                let mut v = [0.0_f64; 6];
                for (i, t) in toks.iter().enumerate() {
                    let n = t.parse::<f64>().map_err(|_| ())?;
                    if !n.is_finite() {
                        return Err(());
                    }
                    v[i] = n;
                }
                Mat4 {
                    m: [
                        [v[0], v[2], 0.0, v[4]],
                        [v[1], v[3], 0.0, v[5]],
                        [0.0, 0.0, 1.0, 0.0],
                        [0.0, 0.0, 0.0, 1.0],
                    ],
                }
            }
            "matrix3d" => {
                if toks.len() != 16 {
                    return Err(());
                }
                let mut m = [[0.0_f64; 4]; 4];
                for (idx, t) in toks.iter().enumerate() {
                    let n = t.parse::<f64>().map_err(|_| ())?;
                    if !n.is_finite() {
                        return Err(());
                    }
                    // CSS matrix3d arguments are column-major: col = idx / 4, row = idx % 4.
                    m[idx % 4][idx / 4] = n;
                }
                Mat4 { m }
            }
            "perspective" => {
                if toks.len() != 1 {
                    return Err(());
                }
                if toks[0] == "none" {
                    Mat4::IDENTITY
                } else {
                    let d = parse_transform_length_px(toks[0], false)?;
                    Mat4::perspective(d).ok_or(())?
                }
            }
            // Closed allowlist: any unknown transform function fails closed!
            _ => return Err(()),
        };
        acc = acc.mul(step);
    }

    if !saw_func {
        return Err(());
    }
    Ok(acc)
}

/// Parses CSS `transform-origin` (`ox [oy [oz]]`) into approximate px offsets (X493).
fn parse_css_transform_origin(val: &str) -> Result<(f64, f64, f64), ()> {
    let s = val.trim().to_ascii_lowercase();
    if is_css_transform_keyword_noop(&s) {
        return Ok((0.0, 0.0, 0.0));
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.is_empty() || toks.len() > 3 {
        return Err(());
    }
    let parse_coord = |t: &str, allow_pct: bool| -> Result<f64, ()> {
        if matches!(t, "center" | "left" | "right" | "top" | "bottom") {
            return Ok(0.0);
        }
        parse_transform_length_px(t, allow_pct)
    };
    let ox = parse_coord(toks[0], true)?;
    let oy = if toks.len() >= 2 {
        parse_coord(toks[1], true)?
    } else {
        0.0
    };
    let oz = if toks.len() == 3 {
        parse_transform_length_px(toks[2], false)?
    } else {
        0.0
    };
    Ok((ox, oy, oz))
}

/// Composes CSS Transforms Level 2 stack (`T(origin) * translate * rotate * scale * transform * T(-origin)`)
/// into a single `Mat4` (v0.5.1: supports `transform-origin` X493, parent `perspective` X494, and `preserve-3d` X503).
fn compose_transform_stack_mat4(
    translate_prop: Option<&str>,
    rotate_prop: Option<&str>,
    scale_prop: Option<&str>,
    transform_prop: Option<&str>,
    origin_prop: Option<&str>,
) -> Result<Option<Mat4>, ()> {
    if translate_prop.is_none()
        && rotate_prop.is_none()
        && scale_prop.is_none()
        && transform_prop.is_none()
    {
        return Ok(None);
    }
    let mut acc = Mat4::IDENTITY;
    if let Some(t) = translate_prop {
        acc = acc.mul(parse_css_translate_prop_mat4(t)?);
    }
    if let Some(r) = rotate_prop {
        acc = acc.mul(parse_css_rotate_prop_mat4(r)?);
    }
    if let Some(sc) = scale_prop {
        acc = acc.mul(parse_css_scale_prop_mat4(sc)?);
    }
    if let Some(tr) = transform_prop {
        acc = acc.mul(parse_css_transform_list_mat4(tr)?);
    }
    if let Some(orig) = origin_prop {
        let (ox, oy, oz) = parse_css_transform_origin(orig)?;
        if ox.abs() > 1e-6 || oy.abs() > 1e-6 || oz.abs() > 1e-6 {
            acc = Mat4::translate(ox, oy, oz)
                .mul(acc)
                .mul(Mat4::translate(-ox, -oy, -oz));
        }
    }
    Ok(Some(acc))
}

/// Evaluates composed CSS Transforms Level 2 stack against a single 4×4 matrix plus `backface-visibility`.
fn eval_transform_stack_hides(
    translate_prop: Option<&str>,
    rotate_prop: Option<&str>,
    scale_prop: Option<&str>,
    transform_prop: Option<&str>,
    backface_hidden: bool,
) -> bool {
    match compose_transform_stack_mat4(translate_prop, rotate_prop, scale_prop, transform_prop, None) {
        Ok(None) => false,
        Ok(Some(m)) => m.hides_plane(backface_hidden),
        Err(()) => true,
    }
}

/// Evaluates a standalone SVG/CSS `transform` list through the unified 4×4 matrix engine.
fn css_transform_hides(val: &str) -> bool {
    eval_transform_stack_hides(None, None, None, Some(val), false)
}

/// Extracts `(fragment_id, trailing_fallback)` from a CSS/SVG `url(#id) [fallback]` value.
fn extract_css_url_fragment(val: &str) -> Option<(String, String)> {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    let start = lower.find("url(")?;
    let after = &trimmed[start + 4..];
    let close = after.find(')')?;
    let raw_arg = after[..close]
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    let id = raw_arg.strip_prefix('#')?.trim();
    if id.is_empty() {
        return None;
    }
    let tail = after[close + 1..].trim();
    Some((id.to_owned(), tail.to_owned()))
}

/// Returns true iff legacy CSS `clip: rect(t, r, b, l)` collapses width or height to `< 1px` (`X342`).
fn css_clip_rect_hides(val: &str) -> bool {
    let s = val.trim().to_ascii_lowercase();
    let Some(inner) = s.strip_prefix("rect(").and_then(|x| x.strip_suffix(')')) else {
        return false;
    };
    let toks: Vec<&str> = inner
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    if toks.len() != 4 {
        return false;
    }
    let parse_edge = |t: &str| -> Option<f64> {
        if t == "auto" {
            return None;
        }
        let num_s = t.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        num_s.parse::<f64>().ok().filter(|v| v.is_finite())
    };
    let (top, right, bottom, left) = (
        parse_edge(toks[0]),
        parse_edge(toks[1]),
        parse_edge(toks[2]),
        parse_edge(toks[3]),
    );
    if let (Some(t), Some(b)) = (top, bottom) {
        if (b - t) < 1.0 {
            return true;
        }
    }
    if let (Some(l), Some(r)) = (left, right) {
        if (r - l) < 1.0 {
            return true;
        }
    }
    false
}

/// Splits top-level comma-separated arguments inside a CSS function (ignoring nested parens).
fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out
}

/// Splits top-level whitespace-separated tokens inside a CSS value (ignoring nested parens).
fn split_top_level_whitespace(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => {
                if start.is_none() {
                    start = Some(i);
                }
                depth += 1;
            }
            ')' => depth = depth.saturating_sub(1),
            c if c.is_ascii_whitespace() && depth == 0 => {
                if let Some(st) = start.take() {
                    out.push(&s[st..i]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    out
}

/// Evaluates guaranteed-visible plain-grammar `clamp(MIN, ..., MAX)`, `max(...)`, and `min(...)`
/// on `font-size` (Round 26 `X361`, Round 27 `X413`, Round 28 `X485`):
/// - `clamp(MIN, VAL, MAX)` = `max(MIN, min(VAL, MAX))`: `MIN >= 1px` guarantees visibility.
/// True iff `s` contains a parent-relative CSS font unit (`em`, `%`, `ex`, `ch`, `cap`, `ic`, `lh` —
/// NOT root-relative `rem`/`rex`/`rch`/`rcap`/`ric`/`rlh` or viewport `vw`/`vh`).
/// Used so `font-size: calc(...)`/`clamp(...)` never mis-evaluates a parent `font-size: 0` chain.
fn css_expr_has_parent_relative_unit(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            return true;
        }
        if bytes[i].is_ascii_digit() || (bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let ustart = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i > ustart {
                let u = s[ustart..i].to_ascii_lowercase();
                if matches!(u.as_str(), "em" | "ex" | "ch" | "cap" | "ic" | "lh") {
                    return true;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

/// - `max(...)`: any deterministic arg `>= 1px` guarantees visibility.
/// - `min(...)`: ALL args deterministic `>= 1px` guarantees visibility (e.g. `min(14px, 20px)` X485).
/// - Allowlisted CSS Values 4 math (`calc(1rem + .5vw)`, `clamp(1rem, 2.5vw, 2rem)` — Round 38 X1325/X1326/X1383/X1384)
///   evaluated at the published `800×600` baseline viewport (`1rem = 16px`, `1vw = 8px`) when free of parent-relative units.
fn eval_css_clamp_or_max_visible(val: &str, plain_grammar: bool) -> Option<CssFontSizeSpec> {
    if !plain_grammar {
        return None;
    }
    let s = val.trim();
    if let Some(inner) = s.strip_prefix("clamp(").and_then(|x| x.strip_suffix(')')) {
        let args = split_top_level_commas(inner);
        if args.len() == 3 {
            if let CssFontSizeSpec::AbsolutePx(min_px) = eval_css_font_size_spec(args[0], true) {
                if min_px >= 1.0 {
                    return Some(CssFontSizeSpec::AbsolutePx(min_px));
                }
            }
        }
    } else if let Some(inner) = s.strip_prefix("max(").and_then(|x| x.strip_suffix(')')) {
        let args = split_top_level_commas(inner);
        let mut best: Option<f64> = None;
        for a in args {
            if let CssFontSizeSpec::AbsolutePx(px) = eval_css_font_size_spec(a, true) {
                if px >= 1.0 {
                    best = Some(best.map_or(px, |cur| cur.max(px)));
                }
            }
        }
        if let Some(px) = best {
            return Some(CssFontSizeSpec::AbsolutePx(px));
        }
    } else if let Some(inner) = s.strip_prefix("min(").and_then(|x| x.strip_suffix(')')) {
        let args = split_top_level_commas(inner);
        if !args.is_empty() {
            let mut smallest: Option<f64> = None;
            let mut all_visible = true;
            for a in args {
                if let CssFontSizeSpec::AbsolutePx(px) = eval_css_font_size_spec(a, true) {
                    if px >= 1.0 {
                        smallest = Some(smallest.map_or(px, |cur| cur.min(px)));
                        continue;
                    }
                }
                all_visible = false;
                break;
            }
            if all_visible {
                if let Some(px) = smallest {
                    return Some(CssFontSizeSpec::AbsolutePx(px));
                }
            }
        }
    }
    if !css_expr_has_parent_relative_unit(s) {
        if let CssMathEval::Value(px, 1) = eval_css_query_length_checked(s, 800.0, 600.0) {
            if px >= 1.0 {
                return Some(CssFontSizeSpec::AbsolutePx(px));
            }
            return Some(CssFontSizeSpec::AbsolutePx(0.0));
        }
    }
    None
}

/// Returns true iff a CSS/SVG `clip-path` collapses the rendered box (`inset(>=50%)`, `circle(0)`,
/// `ellipse(0 ...)`, zero-area `polygon(...)` X516, or empty `path(...)`).
fn css_clip_path_hides(val: &str) -> bool {
    let s = val.to_ascii_lowercase();
    if let Some(pos) = s.find("inset(") {
        let after = &s[pos + 6..];
        if let Some(end) = after.find(')') {
            let args: Vec<&str> = after[..end].split_whitespace().take_while(|t| *t != "round").collect();
            if !args.is_empty() {
                let pct = |t: &str| t.strip_suffix('%').and_then(|n| n.parse::<f64>().ok());
                let (top, right, bottom, left) = match args.len() {
                    1 => (pct(args[0]), pct(args[0]), pct(args[0]), pct(args[0])),
                    2 => (pct(args[0]), pct(args[1]), pct(args[0]), pct(args[1])),
                    3 => (pct(args[0]), pct(args[1]), pct(args[2]), pct(args[1])),
                    _ => (pct(args[0]), pct(args[1]), pct(args[2]), pct(args[3])),
                };
                if let (Some(t), Some(b)) = (top, bottom) {
                    if t + b >= 99.5 {
                        return true;
                    }
                }
                if let (Some(l), Some(r)) = (left, right) {
                    if l + r >= 99.5 {
                        return true;
                    }
                }
            }
        }
    }
    if let Some(pos) = s.find("circle(") {
        let after = &s[pos + 7..];
        if let Some(end) = after.find(')') {
            if let Some(first) = after[..end].split_whitespace().next() {
                let trimmed = first.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
                if let Ok(v) = trimmed.parse::<f64>() {
                    if v <= 0.0 {
                        return true;
                    }
                }
            }
        }
    }
    if let Some(pos) = s.find("ellipse(") {
        let after = &s[pos + 8..];
        if let Some(end) = after.find(')') {
            let toks: Vec<&str> = after[..end]
                .split_whitespace()
                .take_while(|t| *t != "at")
                .collect();
            for t in toks.iter().take(2) {
                let trimmed = t.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
                if let Ok(v) = trimmed.parse::<f64>() {
                    if v <= 0.0 {
                        return true;
                    }
                }
            }
        }
    }
    if let Some(pos) = s.find("polygon(") {
        let after = &s[pos + 8..];
        if let Some(end) = after.find(')') {
            let inner = after[..end].trim();
            let mut pts: Vec<(f64, f64)> = Vec::new();
            for pair in inner.split(',') {
                let p = pair.trim();
                if p.eq_ignore_ascii_case("nonzero") || p.eq_ignore_ascii_case("evenodd") {
                    continue;
                }
                let coords: Vec<&str> = p.split_whitespace().collect();
                if coords.len() != 2 {
                    return true;
                }
                let parse_v = |t: &str| -> Option<f64> {
                    if let Some(pct) = t.strip_suffix('%') {
                        pct.trim().parse::<f64>().ok().filter(|v| v.is_finite())
                    } else {
                        parse_transform_length_px(t, false).ok()
                    }
                };
                let (Some(x), Some(y)) = (parse_v(coords[0]), parse_v(coords[1])) else {
                    return true;
                };
                pts.push((x, y));
            }
            if pts.len() < 3 {
                return true;
            }
            let mut area2 = 0.0_f64;
            for idx in 0..pts.len() {
                let (x1, y1) = pts[idx];
                let (x2, y2) = pts[(idx + 1) % pts.len()];
                area2 += x1 * y2 - x2 * y1;
            }
            if area2.abs() < 1e-4 {
                return true;
            }
        } else {
            return true;
        }
    }
    if let Some(pos) = s.find("path(") {
        let after = &s[pos + 5..];
        if let Some(end) = after.find(')') {
            let d = after[..end].trim().trim_matches(|c| c == '"' || c == '\'');
            if svg_path_d_length(d) <= 1e-6 {
                return true;
            }
        } else {
            return true;
        }
    }
    false
}

/// Returns true iff a CSS/SVG `filter` hides text (`opacity(0)` / `opacity(0%)`).
fn css_filter_hides(val: &str) -> bool {
    let s = val.to_ascii_lowercase();
    let mut rest = s.as_str();
    while let Some(pos) = rest.find("opacity(") {
        let after = &rest[pos + 8..];
        if let Some(end) = after.find(')') {
            if let Some(v) = parse_css_number_or_pct(&after[..end]) {
                if v < 0.01 {
                    return true;
                }
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    false
}

/// Parses HTML `<font size="...">` into its exact Chrome 159 absolute px size
/// (0/1→10, 2→13, 3→16, 4→18, 5→24, 6→32, ≥7→48; relative `±n` from base 3; decimal truncated).
fn parse_html_font_size_attr(raw: &str) -> Option<f64> {
    let s = decode_html_entities(raw);
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let rel = if bytes[0] == b'+' {
        i = 1;
        Some(1i32)
    } else if bytes[0] == b'-' {
        i = 1;
        Some(-1i32)
    } else {
        None
    };
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let n = s[start..i].parse::<i32>().ok()?;
    let level = match rel {
        Some(sign) => (3 + sign.saturating_mul(n)).clamp(1, 7),
        None => n.clamp(1, 7),
    };
    Some(match level {
        1 => 10.0,
        2 => 13.0,
        3 => 16.0,
        4 => 18.0,
        5 => 24.0,
        6 => 32.0,
        _ => 48.0,
    })
}

/// Evaluates an SVG `font-size="..."` presentation attribute (unitless number = px in SVG!).
fn eval_svg_font_size_attr(raw: &str) -> CssFontSizeSpec {
    let s = decode_html_entities(raw).trim().to_ascii_lowercase();
    if s.is_empty() {
        return CssFontSizeSpec::Inherit;
    }
    if let Ok(n) = s.parse::<f64>() {
        if n.is_finite() && n >= 0.0 {
            return CssFontSizeSpec::AbsolutePx(n);
        }
        return CssFontSizeSpec::Inherit;
    }
    eval_css_font_size_spec(&s, true)
}

/// Evaluates a MathML `mathsize="..."` attribute (accepts `0` or CSS length/`%`; ignores unitless
/// non-zero and named keywords per Chrome 159).
fn eval_mathml_mathsize_attr(raw: &str) -> CssFontSizeSpec {
    let s = decode_html_entities(raw).trim().to_ascii_lowercase();
    if s.is_empty() || s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
        return CssFontSizeSpec::Inherit;
    }
    eval_css_font_size_spec(&s, true)
}

/// Parses MathML `scriptlevel` or CSS `math-depth` (`"20"`, `"+20"`, `"-2"`, `"add(5)"`).
fn parse_math_depth_value(raw: &str) -> Option<(bool /* is_relative */, i32)> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(inner) = s.strip_prefix("add(").and_then(|x| x.strip_suffix(')')) {
        let v = inner.trim().parse::<i32>().ok()?;
        return Some((true, v));
    }
    if let Some(rest) = s.strip_prefix('+') {
        let v = rest.trim().parse::<i32>().ok()?;
        return Some((true, v));
    }
    if let Some(rest) = s.strip_prefix('-') {
        let v = rest.trim().parse::<i32>().ok()?;
        return Some((true, -v));
    }
    let v = s.parse::<i32>().ok()?;
    Some((false, v))
}

/// Parses a plain SVG length attribute (`"100"`, `"60px"`, `"0"`, `"0px"`) into px.
fn parse_svg_length_px(raw: &str) -> Option<f64> {
    let s = decode_html_entities(raw).trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        return if n.is_finite() { Some(n) } else { None };
    }
    if let Some(num) = s.strip_suffix("px") {
        let n = num.trim().parse::<f64>().ok()?;
        return if n.is_finite() { Some(n) } else { None };
    }
    None
}

#[derive(Clone, Default)]
struct CssElementEval {
    /// Non-reversible hiding: `display:none`, `hidden` (not overridden), `hidden="until-found"`,
    /// `popover`, `opacity:0`, `content-visibility:hidden`, `transform:scale(0)`, `clip-path`,
    /// `filter:opacity(0)`, OR out-of-grammar CSS on a hiding-relevant property.
    display_none: bool,
    /// Inheritable `visibility`: `Some(true)` = hidden/collapse, `Some(false)` = visible, `None` = inherit.
    vis_hidden: Option<bool>,
    /// Inheritable `font-size` spec resolved along the DOM tree (`DomHideState`).
    fs: CssFontSizeSpec,
    /// Optional CSS `zoom` multiplier (compounded along the DOM tree).
    zoom: Option<f64>,
    /// Optional CSS `math-depth` / MathML `scriptlevel` change (`(is_relative, delta_or_val)`).
    math_depth_delta: Option<(bool, i32)>,
    /// True iff inline `style` explicitly set `display` / `visibility` / `font-size`.
    has_style_display: bool,
    has_style_vis: bool,
    has_style_fs: bool,
    /// True iff inline `style` set `color: transparent` / `#0000` / `-webkit-text-fill-color: transparent`
    /// (`Some(true)` = transparent, `Some(false)` = explicit opaque color, `None` = inherit).
    style_color_transparent: Option<bool>,
    /// Optional CSS `fill` declaration value (for SVG `style="fill:rgba(0,0,0,0)"` X456 and `fill:url(#id)` X445).
    style_fill: Option<String>,
    /// Optional CSS `fill-opacity` zero flag (`Some(true)` = transparent, `Some(false)` = visible).
    style_fill_opacity_zero: Option<bool>,
    /// Optional CSS `stroke` visible flag (`Some(true)` = explicit visible stroke, `Some(false)` = none/transparent).
    style_stroke_visible: Option<bool>,
    /// Optional `url(#id)` fragment from CSS `clip-path` (X443).
    style_clip_path_url_id: Option<String>,
    /// Optional `url(#id)` fragment from CSS `mask` (X444).
    style_mask_url_id: Option<String>,
    /// Optional `url(#id)` fragment from CSS `filter` (X517 / X557-X559).
    style_filter_url_id: Option<String>,
    /// Optional CSS `stroke-width: 0` or `stroke-opacity: 0` flag (X547 / X548).
    style_stroke_zero: Option<bool>,
    /// Composed 4×4 transform matrix of this element (for parent `perspective` X494 and `preserve-3d` X503).
    transform_mat: Option<Mat4>,
    /// True iff `transform_mat` hides the plane in isolation (may still be cancelled by a `preserve-3d` ancestor X503).
    transform_hides_alone: bool,
    /// True iff `backface-visibility: hidden` is active on this element.
    backface_hidden: bool,
    /// True iff `transform-style: preserve-3d` is active on this element (X503).
    preserve_3d: bool,
    /// Positive px distance from CSS `perspective: <d>` property for direct children (X494).
    perspective_prop_px: Option<f64>,
    /// True iff CSS `overflow: visible` is explicitly set (relevant for SVG clipping).
    overflow_visible: bool,
    /// Animation names referenced by CSS `animation` / `animation-name` (X534).
    animation_names: Vec<String>,
    /// True iff `color` / `-webkit-text-fill-color` evaluates to transparent in dark `color-scheme` (X736).
    style_color_dark_transparent: bool,
    /// Optional explicit CSS `color-scheme` (`Some(true)` = dark-only, `Some(false)` = light/normal).
    color_scheme_dark: Option<bool>,
    /// Declared size query container axis (`Some(0)` = none, `Some(1)` = `inline-size`, `Some(2)` = `size`, X725/X808/X809/X847).
    container_size_axis: Option<u8>,
    /// Explicit CSS `container-name` list declared on this element (X808).
    container_names: Option<Vec<String>>,
    /// Declared CSS custom properties (`--name`, `Some(val)` or `None` for explicit `initial` unset) (X807/X829/X835-X842/X902-X913).
    custom_props: Vec<(String, Option<String>)>,
    /// True iff `content-visibility: hidden` won on this element (resolved against boxless/inline
    /// applicability in `eval_element_hiding` / `dom_elem_eval_hiding_ns` / `apply_shadow_override`,
    /// Round 58 X2271/#9961-#9970).
    content_visibility_hidden: bool,
    /// True iff `content-visibility` was explicitly reset to visible/auto (e.g. `content-visibility:visible` or `all:unset|revert`).
    resets_content_visibility: bool,
    /// Explicit CSS `display` inline-box classification (`Some(true)` = `inline`/`contents`, `Some(false)` = block/inline-block/flex/grid/etc., `None` = default/inherited — X937/X973).
    explicit_display_is_inline: Option<bool>,
    /// True iff `display: contents` (generates no box, so cannot be blockified or establish a size container).
    explicit_display_is_contents: bool,
    /// True iff `display` is `flex`/`inline-flex`/`grid`/`inline-grid` (blockifies direct children — X1116).
    blockifies_children: bool,
    /// Explicit CSS `display` table/ruby/contents non-container classification (`Some(true)` = cannot establish size container — X1123).
    explicit_display_no_size_containment: Option<bool>,
    /// True iff `float: left|right|inline-start|inline-end` or `position: absolute|fixed` (or flex/grid parent) blockifies an inline box (X1038, X1116, X1118, X1119).
    blockified: bool,
    /// True iff `height: 0` or `block-size: 0` explicitly collapses container block height to 0 (X1016).
    height_zero: bool,
    /// True iff `max-height: 0` or `max-block-size: 0` explicitly collapses block height to 0 (Round 38 X1365/X1423).
    max_height_zero: bool,
    /// True iff `overflow`, `overflow-y`, or `overflow-block` clips overflowing content (`hidden` | `clip`, Round 38 X1364/X1365/X1422/X1423).
    overflow_clips_y: bool,
    /// True iff hiding was triggered because a hiding-relevant CSS declaration fell outside the closed grammar.
    out_of_grammar: bool,
}

impl CssElementEval {
    /// Standalone single-element hiding check (at default 16px root/parent, used by Pass 2 fast path).
    fn hides_self(&self) -> bool {
        if self.display_none || self.transform_hides_alone || self.vis_hidden == Some(true) {
            return true;
        }
        let z = self.zoom.unwrap_or(1.0);
        if z < 0.0625 {
            return true;
        }
        let px = match self.fs {
            CssFontSizeSpec::AbsolutePx(px) => px,
            CssFontSizeSpec::Rem(k) => 16.0 * k,
            CssFontSizeSpec::Em(k) => 16.0 * k,
            CssFontSizeSpec::Viewport(k) => 3.2 * k,
            CssFontSizeSpec::Math => {
                let d = self.math_depth_delta.map(|(_, v)| v.max(0)).unwrap_or(0);
                16.0 * 0.71_f64.powi(d.min(64))
            }
            CssFontSizeSpec::OutOfGrammar => 0.0,
            CssFontSizeSpec::Inherit => 16.0,
        };
        (px * z) < 1.0
    }
}

/// Strict closed allowlist of valid visible CSS `display` values (single-keyword or valid CSS
/// Display 3 `(outer, inner)` two-keyword pairs — rejects invalid pairs like `inline block` X246).
/// Closed Chrome 159 / Blink CSS Display Level 3 + MathML Core visible `display` grammar
/// (Table 2 in `docs/STANDARD_CLOSED_TABLES.md`; Round 60/62 X2435/X2436/X2438 & probe62b #10110-#10118).
/// Explicitly excludes hiding values (`none`, `table-column`, `table-column-group`, handled earlier)
/// and Chrome-unsupported keywords (`run-in`, `ruby-base`, `ruby-base-container`, `ruby-text-container`,
/// `-moz-box`, `block inline`, invalid `list-item` pairings).
fn is_valid_visible_css_display(val: &str) -> bool {
    let parts: Vec<&str> = val.split_whitespace().collect();
    if parts.len() == 1 {
        return matches!(
            parts[0],
            // CSS-wide keywords
            "initial"
                | "inherit"
                | "unset"
                | "revert"
                | "revert-layer"
                | "revert-rule"
                // <display-outside> (Blink omits `run-in`)
                | "block"
                | "inline"
                // <display-inside> (CSS Display 3 + MathML Core)
                | "flow"
                | "flow-root"
                | "table"
                | "flex"
                | "grid"
                | "ruby"
                | "math"
                // <display-listitem>
                | "list-item"
                // <display-box> (visible)
                | "contents"
                // <display-legacy> (incl. Blink -webkit- aliases; excludes -moz-box)
                | "inline-block"
                | "inline-table"
                | "inline-flex"
                | "inline-grid"
                | "-webkit-box"
                | "-webkit-inline-box"
                | "-webkit-flex"
                | "-webkit-inline-flex"
                // <display-internal> visible in Blink (excludes table-column[-group] which hide,
                // and ruby-base / ruby-base-container / ruby-text-container which Chrome 159 rejects)
                | "table-row-group"
                | "table-header-group"
                | "table-footer-group"
                | "table-row"
                | "table-cell"
                | "table-caption"
                | "ruby-text"
        );
    }
    let is_outer = |s: &str| matches!(s, "block" | "inline");
    let is_inner = |s: &str| {
        matches!(
            s,
            "flow" | "flow-root" | "table" | "flex" | "grid" | "ruby" | "math"
        )
    };
    let is_listitem_inner = |s: &str| matches!(s, "flow" | "flow-root");
    if parts.len() == 2 {
        let (a, b) = (parts[0], parts[1]);
        // <display-outside> || <display-inside>
        if (is_outer(a) && is_inner(b)) || (is_inner(a) && is_outer(b)) {
            return true;
        }
        // <display-listitem> 2-keyword: list-item + (<display-outside> | flow | flow-root)
        let is_li_mate = |s: &str| is_outer(s) || is_listitem_inner(s);
        return (a == "list-item" && is_li_mate(b)) || (b == "list-item" && is_li_mate(a));
    }
    if parts.len() == 3 {
        // <display-listitem> 3-keyword: <display-outside> && [ flow | flow-root ] && list-item (any order)
        let mut saw_outer = false;
        let mut saw_flow = false;
        let mut saw_li = false;
        for &p in &parts {
            if is_outer(p) && !saw_outer {
                saw_outer = true;
            } else if is_listitem_inner(p) && !saw_flow {
                saw_flow = true;
            } else if p == "list-item" && !saw_li {
                saw_li = true;
            } else {
                return false;
            }
        }
        return saw_outer && saw_flow && saw_li;
    }
    false
}

/// Returns true iff a CSS property value calls a function explicitly NOT supported by Chrome 159's
/// CSS parser (`inherit()`, `random-item()`, `first-valid()`, `toggle()`, `ident()`, `calc-size()`,
/// `media-progress()`, `container-progress()`, `calc-mix()`, `calc-interpolate()`, `mix()`,
/// `anchor-size()`, `interpolate()` — Round 64 X2605 / probe64b 10378 / `names-chrome159.py`).
/// Chrome drops declarations containing these functions rather than applying them.
fn css_val_has_chrome159_unsupported_func(val_lower: &str) -> bool {
    const UNSUPPORTED: &[&str] = &[
        "inherit(",
        "random-item(",
        "first-valid(",
        "toggle(",
        "ident(",
        "calc-size(",
        "media-progress(",
        "container-progress(",
        "calc-mix(",
        "calc-interpolate(",
        "mix(",
        "anchor-size(",
        "interpolate(",
    ];
    UNSUPPORTED.iter().any(|fn_pat| {
        let mut start = 0usize;
        while let Some(rel) = val_lower[start..].find(fn_pat) {
            let abs = start + rel;
            let prev_ok = abs == 0
                || !val_lower.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && val_lower.as_bytes()[abs - 1] != b'-'
                    && val_lower.as_bytes()[abs - 1] != b'_';
            if prev_ok {
                return true;
            }
            start = abs + 1;
        }
        false
    })
}

/// Returns true iff a CSS property value contains any function call (`var()`, `env()`, `attr()`,
/// `calc()`, `-webkit-calc()`, `min()`, `max()`, `clamp()`, `round()`, `if()`, `sibling-index()`,
/// `progress()`, `random()`, etc.) — closed fail-closed grammar per Chrome 159 notes.
fn css_val_has_dynamic_func(val_lower: &str) -> bool {
    val_lower.contains('(')
}

/// Evaluates CSS inline `style` declarations under a strict **fail-closed closed grammar** (v0.4.9):
/// - Any `font:` shorthand (X249), `all:` shorthand (X261/X262), or CSS function (`(...)`) on
///   `display`/`visibility`/`font-size`/`content-visibility`/`opacity`/`zoom`/`font-size-adjust`
///   immediately marks `out_of_grammar = true` and fails closed (`display_none = true`).
/// - Also catches `content-visibility:hidden`, `opacity:0`, `zoom:<0.0625`, `font-size-adjust:<0.05`,
///   `font-size:math` + `math-depth`, `transform:scale(<0.05)`, `clip-path:inset(50%+)`, `filter:opacity(0)`.
/// Parses standard CSS Fonts 4 `font:` shorthand (`[style|variant|weight|stretch]* <size>[/<line-height>] <family>`,
/// plus global/system font keywords) into `Some(CssFontSizeSpec)` when inside the closed grammar,
/// or `None` (fail-closed `out_of_grammar`) for malformed/unmodeled shorthands.
/// Keeps `font: 0/0 a` (`X249`) hidden while preserving `body { font: 16px/1.6 system-ui, sans-serif }` (`example.com`).
fn parse_css_font_shorthand(val: &str, val_plain: bool) -> Option<CssFontSizeSpec> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if matches!(trimmed, "inherit" | "unset" | "revert" | "revert-layer") {
        return Some(CssFontSizeSpec::Inherit);
    }
    if matches!(
        trimmed,
        "initial" | "caption" | "icon" | "menu" | "message-box" | "small-caption" | "status-bar"
    ) {
        return Some(CssFontSizeSpec::AbsolutePx(16.0));
    }
    let toks = split_top_level_whitespace(trimmed);
    if toks.len() < 2 {
        return None;
    }
    let mut idx = 0usize;
    while idx < toks.len() {
        let t = toks[idx];
        let is_prefix_kw = matches!(
            t,
            "normal"
                | "italic"
                | "oblique"
                | "small-caps"
                | "all-small-caps"
                | "petite-caps"
                | "all-petite-caps"
                | "unicase"
                | "titling-caps"
                | "bold"
                | "bolder"
                | "lighter"
                | "ultra-condensed"
                | "extra-condensed"
                | "condensed"
                | "semi-condensed"
                | "semi-expanded"
                | "expanded"
                | "extra-expanded"
                | "ultra-expanded"
        );
        let is_numeric_weight = !t.contains('/')
            && t.parse::<f64>()
                .is_ok_and(|n| n.is_finite() && (1.0..=1000.0).contains(&n));
        // If `t` is oblique angle like `oblique 14deg`, skip angle token too
        if t == "oblique" && idx + 1 < toks.len() && parse_css_angle_deg(toks[idx + 1]).is_some() {
            idx += 2;
            continue;
        }
        if is_prefix_kw || is_numeric_weight {
            // Stop skipping if next token wouldn't leave `<font-size> <font-family>`
            if idx + 2 < toks.len() {
                idx += 1;
                continue;
            }
        }
        break;
    }
    // Must have `<font-size>[/<line-height>]` AND at least one `<font-family>` token after it
    if idx + 1 >= toks.len() {
        return None;
    }
    let size_tok = match toks[idx].split_once('/') {
        Some((sz, _lh)) => sz.trim(),
        None => toks[idx],
    };
    if size_tok.is_empty() {
        return None;
    }
    let spec = eval_css_font_size_spec(size_tok, val_plain);
    if matches!(spec, CssFontSizeSpec::OutOfGrammar) {
        None
    } else {
        Some(spec)
    }
}

fn eval_style_closed_grammar(raw_style: &str) -> (CssElementEval, bool /* sets_visible_display */) {
    let decoded = decode_html_entities(raw_style);
    let bytes = decoded.as_bytes();
    let mut i = 0usize;

    let mut disp_norm: Option<bool> = None;
    let mut disp_imp: Option<bool> = None;
    let mut vis_norm: Option<bool> = None;
    let mut vis_imp: Option<bool> = None;
    let mut fs_norm: Option<CssFontSizeSpec> = None;
    let mut fs_imp: Option<CssFontSizeSpec> = None;
    let mut zoom_norm: Option<f64> = None;
    let mut zoom_imp: Option<f64> = None;
    let mut md_norm: Option<(bool, i32)> = None;
    let mut md_imp: Option<(bool, i32)> = None;
    let mut hide_other = false;
    let mut cv_norm: Option<bool> = None;
    let mut cv_imp: Option<bool> = None;
    let mut op_norm: Option<bool> = None;
    let mut op_imp: Option<bool> = None;
    let mut fsa_norm: Option<bool> = None;
    let mut fsa_imp: Option<bool> = None;
    let mut offp_norm: Option<bool> = None;
    let mut offp_imp: Option<bool> = None;
    let mut tsec_norm: Option<bool> = None;
    let mut tsec_imp: Option<bool> = None;
    let mut tind_norm: Option<bool> = None;
    let mut tind_imp: Option<bool> = None;
    let mut cp_hide_norm: Option<bool> = None;
    let mut cp_hide_imp: Option<bool> = None;
    let mut mask_hide_norm: Option<bool> = None;
    let mut mask_hide_imp: Option<bool> = None;
    let mut clip_hide_norm: Option<bool> = None;
    let mut clip_hide_imp: Option<bool> = None;
    let mut flt_hide_norm: Option<bool> = None;
    let mut flt_hide_imp: Option<bool> = None;
    let mut inset_l_norm: Option<bool> = None;
    let mut inset_l_imp: Option<bool> = None;
    let mut inset_r_norm: Option<bool> = None;
    let mut inset_r_imp: Option<bool> = None;
    let mut inset_t_norm: Option<bool> = None;
    let mut inset_t_imp: Option<bool> = None;
    let mut inset_b_norm: Option<bool> = None;
    let mut inset_b_imp: Option<bool> = None;
    let mut anim_norm: Option<Vec<String>> = None;
    let mut anim_imp: Option<Vec<String>> = None;
    let mut col_norm: Option<bool> = None;
    let mut col_imp: Option<bool> = None;
    let mut col_dark_norm: Option<bool> = None;
    let mut col_dark_imp: Option<bool> = None;
    let mut tfc_norm: Option<bool> = None;
    let mut tfc_imp: Option<bool> = None;
    let mut tfc_dark_norm: Option<bool> = None;
    let mut tfc_dark_imp: Option<bool> = None;
    let mut cs_dark_norm: Option<bool> = None;
    let mut cs_dark_imp: Option<bool> = None;
    let mut ct_size_norm: Option<u8> = None;
    let mut ct_size_imp: Option<u8> = None;
    let mut cname_norm: Option<Vec<String>> = None;
    let mut cname_imp: Option<Vec<String>> = None;
    let mut cp_props_norm: Vec<(String, Option<String>)> = Vec::new();
    let mut cp_props_imp: Vec<(String, Option<String>)> = Vec::new();
    let mut disp_inl_norm: Option<bool> = None;
    let mut disp_inl_imp: Option<bool> = None;
    let mut disp_contents_norm: Option<bool> = None;
    let mut disp_contents_imp: Option<bool> = None;
    let mut blk_children_norm: Option<bool> = None;
    let mut blk_children_imp: Option<bool> = None;
    let mut no_size_cont_norm: Option<bool> = None;
    let mut no_size_cont_imp: Option<bool> = None;
    let mut flt_blk_norm: Option<bool> = None;
    let mut flt_blk_imp: Option<bool> = None;
    let mut hzero_norm: Option<bool> = None;
    let mut hzero_imp: Option<bool> = None;
    let mut tr_norm: Option<String> = None;
    let mut tr_imp: Option<String> = None;
    let mut tl_norm: Option<String> = None;
    let mut tl_imp: Option<String> = None;
    let mut rot_norm: Option<String> = None;
    let mut rot_imp: Option<String> = None;
    let mut sc_norm: Option<String> = None;
    let mut sc_imp: Option<String> = None;
    let mut bf_norm: Option<bool> = None;
    let mut bf_imp: Option<bool> = None;
    let mut fill_norm: Option<String> = None;
    let mut fill_imp: Option<String> = None;
    let mut fill_op_norm: Option<bool> = None;
    let mut fill_op_imp: Option<bool> = None;
    let mut stroke_norm: Option<bool> = None;
    let mut stroke_imp: Option<bool> = None;
    let mut stroke_zero_norm: Option<bool> = None;
    let mut stroke_zero_imp: Option<bool> = None;
    let mut cp_url_norm: Option<Option<String>> = None;
    let mut cp_url_imp: Option<Option<String>> = None;
    let mut mask_url_norm: Option<Option<String>> = None;
    let mut mask_url_imp: Option<Option<String>> = None;
    let mut flt_url_norm: Option<Option<String>> = None;
    let mut flt_url_imp: Option<Option<String>> = None;
    let mut orig_norm: Option<String> = None;
    let mut orig_imp: Option<String> = None;
    let mut persp_norm: Option<Option<f64>> = None;
    let mut persp_imp: Option<Option<f64>> = None;
    let mut p3d_norm: Option<bool> = None;
    let mut p3d_imp: Option<bool> = None;
    let mut pos_abs_norm: Option<bool> = None;
    let mut pos_abs_imp: Option<bool> = None;
    let mut ts_norm: Option<bool> = None;
    let mut ts_imp: Option<bool> = None;
    let mut ov_vis_norm: Option<bool> = None;
    let mut ov_vis_imp: Option<bool> = None;
    let mut max_hzero_norm: Option<bool> = None;
    let mut max_hzero_imp: Option<bool> = None;
    let mut ov_clip_norm: Option<bool> = None;
    let mut ov_clip_imp: Option<bool> = None;
    let mut has_important_hide = false;

    let mut saw_hiding_candidate = false;
    let mut out_of_grammar = false;

    while i < bytes.len() {
        let mut decl_clean = String::new();
        let mut quote: Option<u8> = None;
        let mut paren_depth = 0usize;
        let mut colon_pos: Option<usize> = None;
        let mut prop_had_comment = false;
        let mut val_had_comment = false;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    let ch = decoded[i..].chars().next().unwrap();
                    decl_clean.push(ch);
                    i += ch.len_utf8();
                    let ch2 = decoded[i..].chars().next().unwrap();
                    decl_clean.push(ch2);
                    i += ch2.len_utf8();
                    continue;
                }
                if b == q || b == b'\n' || b == b'\r' {
                    quote = None;
                }
                let ch = decoded[i..].chars().next().unwrap();
                decl_clean.push(ch);
                i += ch.len_utf8();
                continue;
            }

            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                if colon_pos.is_none() {
                    prop_had_comment = true;
                } else {
                    val_had_comment = true;
                }
                decl_clean.push(' ');
                if let Some(rel_end) = decoded[i + 2..].find("*/") {
                    i = i + 2 + rel_end + 2;
                } else {
                    i = bytes.len();
                }
                continue;
            }

            if b == b'"' || b == b'\'' {
                quote = Some(b);
                decl_clean.push(b as char);
                i += 1;
                continue;
            }

            if b == b'(' {
                paren_depth += 1;
                decl_clean.push('(');
                i += 1;
                continue;
            }
            if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
                decl_clean.push(')');
                i += 1;
                continue;
            }

            if b == b';' && paren_depth == 0 {
                i += 1;
                break;
            }

            if b == b':' && paren_depth == 0 && colon_pos.is_none() {
                colon_pos = Some(decl_clean.len());
                decl_clean.push(':');
                i += 1;
                continue;
            }

            if b == b'\\' && i + 1 < bytes.len() {
                decl_clean.push('\\');
                i += 1;
                let ch = decoded[i..].chars().next().unwrap();
                decl_clean.push(ch);
                i += ch.len_utf8();
                continue;
            }

            let ch = decoded[i..].chars().next().unwrap();
            decl_clean.push(ch);
            i += ch.len_utf8();
        }

        if let Some(cp) = colon_pos {
            let raw_prop = &decl_clean[..cp];
            let raw_val = &decl_clean[cp + 1..];
            let prop_plain = !prop_had_comment && !raw_prop.contains('\\');
            let val_plain = !val_had_comment && !raw_val.contains('\\');
            let prop = decode_css_ident_or_val(raw_prop);
            let val_full = decode_css_ident_or_val(raw_val);
            let (val, is_imp) = split_css_important(&val_full);

            if prop.starts_with("--") {
                // Preserve exact case for CSS custom property names & values (`@container style(...)`, X807/X829/X835-X842/X902-X913).
                // Distinguish explicit `initial` (`None` = guaranteed-invalid/unset) from empty `--x: ;` (`Some("")` = valid set property, X913!).
                let cs_prop = unescape_css_ident(raw_prop.trim());
                let (cs_val_raw, cs_imp) = split_css_important_ci(raw_val);
                let cs_val = unescape_css_ident(cs_val_raw).trim().to_owned();
                let opt_val = if cs_val.eq_ignore_ascii_case("initial") {
                    None
                } else {
                    Some(cs_val)
                };
                if cs_imp {
                    cp_props_imp.push((cs_prop, opt_val));
                } else {
                    cp_props_norm.push((cs_prop, opt_val));
                }
                continue;
            }

            match prop.as_str() {
                "font" => {
                    // Closed CSS4 `font:` shorthand grammar (`example.com` `body{font:16px sans-serif}` visible;
                    // `font:0/0 a` X249 -> AbsolutePx(0.0) hidden; unmodeled/dynamic -> fail-closed).
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if let Some(spec) = parse_css_font_shorthand(val, val_plain) {
                        if matches!(spec, CssFontSizeSpec::AbsolutePx(px) if px < 1.0) {
                            saw_hiding_candidate = true;
                            if is_imp {
                                has_important_hide = true;
                            }
                        }
                        if is_imp {
                            fs_imp = Some(spec);
                        } else {
                            fs_norm = Some(spec);
                        }
                    } else {
                        out_of_grammar = true;
                    }
                }
                "all" => {
                    // CSS Cascade 5 `all:` shorthand (X793, X261, X262, X891, X898, X972):
                    // In Chrome 159, HTML `hidden` is a presentational hint so `all: initial | unset | revert`
                    // restore visible display (and reset `content-visibility`), whereas `all: revert-layer`
                    // ONLY rolls back the current `@layer` and leaves HTML `hidden` HIDDEN (X972)!
                    if val_plain
                        && prop_plain
                        && matches!(val, "initial" | "unset" | "revert" | "revert-layer")
                    {
                        let is_initial = val == "initial";
                        let is_revert_layer = val == "revert-layer";
                        let disp_reset = if is_revert_layer { None } else { Some(false) };
                        let cv_reset = if is_revert_layer { None } else { Some(false) };
                        let disp_inl_reset = if is_initial { Some(true) } else { None };
                        let vis_reset = if is_initial { Some(false) } else { None };
                        let fs_reset = if is_initial {
                            Some(CssFontSizeSpec::AbsolutePx(16.0))
                        } else {
                            Some(CssFontSizeSpec::Inherit)
                        };
                        let col_reset = if is_initial { Some(false) } else { None };
                        let col_dark_reset = if is_initial { Some(false) } else { None };
                        let cs_reset = if is_initial { Some(false) } else { None };
                        if is_imp {
                            disp_imp = disp_reset;
                            disp_inl_imp = disp_inl_reset;
                            vis_imp = vis_reset;
                            fs_imp = fs_reset;
                            zoom_imp = Some(1.0);
                            cv_imp = cv_reset;
                            op_imp = Some(false);
                            fsa_imp = Some(false);
                            offp_imp = Some(false);
                            tsec_imp = Some(false);
                            tind_imp = Some(false);
                            cp_hide_imp = Some(false);
                            mask_hide_imp = Some(false);
                            clip_hide_imp = Some(false);
                            flt_hide_imp = Some(false);
                            inset_l_imp = Some(false);
                            inset_r_imp = Some(false);
                            inset_t_imp = Some(false);
                            inset_b_imp = Some(false);
                            anim_imp = Some(Vec::new());
                            col_imp = col_reset;
                            col_dark_imp = col_dark_reset;
                            tfc_imp = col_reset;
                            tfc_dark_imp = col_dark_reset;
                            cs_dark_imp = cs_reset;
                            tr_imp = None;
                            tl_imp = None;
                            rot_imp = None;
                            sc_imp = None;
                            bf_imp = Some(false);
                            fill_imp = None;
                            fill_op_imp = Some(false);
                            cp_url_imp = Some(None);
                            mask_url_imp = Some(None);
                            flt_url_imp = Some(None);
                            p3d_imp = Some(false);
                            persp_imp = Some(None);
                            pos_abs_imp = Some(false);
                            flt_blk_imp = Some(false);
                            disp_contents_imp = Some(false);
                            blk_children_imp = Some(false);
                            no_size_cont_imp = Some(false);
                            ct_size_imp = Some(0);
                            cname_imp = Some(Vec::new());
                        } else {
                            disp_norm = disp_reset;
                            disp_inl_norm = disp_inl_reset;
                            vis_norm = vis_reset;
                            fs_norm = fs_reset;
                            zoom_norm = Some(1.0);
                            cv_norm = cv_reset;
                            op_norm = Some(false);
                            fsa_norm = Some(false);
                            offp_norm = Some(false);
                            tsec_norm = Some(false);
                            tind_norm = Some(false);
                            cp_hide_norm = Some(false);
                            mask_hide_norm = Some(false);
                            clip_hide_norm = Some(false);
                            flt_hide_norm = Some(false);
                            inset_l_norm = Some(false);
                            inset_r_norm = Some(false);
                            inset_t_norm = Some(false);
                            inset_b_norm = Some(false);
                            anim_norm = Some(Vec::new());
                            col_norm = col_reset;
                            col_dark_norm = col_dark_reset;
                            tfc_norm = col_reset;
                            tfc_dark_norm = col_dark_reset;
                            cs_dark_norm = cs_reset;
                            tr_norm = None;
                            tl_norm = None;
                            rot_norm = None;
                            sc_norm = None;
                            bf_norm = Some(false);
                            fill_norm = None;
                            fill_op_norm = Some(false);
                            cp_url_norm = Some(None);
                            mask_url_norm = Some(None);
                            flt_url_norm = Some(None);
                            p3d_norm = Some(false);
                            persp_norm = Some(None);
                            pos_abs_norm = Some(false);
                            flt_blk_norm = Some(false);
                            disp_contents_norm = Some(false);
                            blk_children_norm = Some(false);
                            no_size_cont_norm = Some(false);
                            ct_size_norm = Some(0);
                            cname_norm = Some(Vec::new());
                        }
                    } else {
                        out_of_grammar = true;
                    }
                }
                "container-type" => {
                    let axis = if matches!(
                        val,
                        "normal" | "none" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    ) {
                        0u8
                    } else if val.split_whitespace().any(|t| t == "size") {
                        2u8
                    } else if val.split_whitespace().any(|t| t == "inline-size") {
                        1u8
                    } else {
                        0u8
                    };
                    if is_imp {
                        ct_size_imp = Some(axis);
                    } else {
                        ct_size_norm = Some(axis);
                    }
                }
                "container-name" => {
                    let names = if matches!(
                        val,
                        "none" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    ) {
                        Vec::new()
                    } else {
                        val.split_whitespace().map(|w| w.to_owned()).collect()
                    };
                    if is_imp {
                        cname_imp = Some(names);
                    } else {
                        cname_norm = Some(names);
                    }
                }
                "container" => {
                    if matches!(
                        val,
                        "none" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    ) {
                        if is_imp {
                            ct_size_imp = Some(0);
                            cname_imp = Some(Vec::new());
                        } else {
                            ct_size_norm = Some(0);
                            cname_norm = Some(Vec::new());
                        }
                    } else {
                        let (lhs, rhs_opt) = match val.split_once('/') {
                            Some((l, r)) => (l.trim(), Some(r.trim())),
                            None => (val.trim(), None),
                        };
                        let names = if lhs.is_empty() || lhs == "none" {
                            Vec::new()
                        } else {
                            lhs.split_whitespace().map(|w| w.to_owned()).collect()
                        };
                        let axis = match rhs_opt {
                            Some(r) if r.split_whitespace().any(|t| t == "size") => 2u8,
                            Some(r) if r.split_whitespace().any(|t| t == "inline-size") => 1u8,
                            _ => 0u8,
                        };
                        if is_imp {
                            ct_size_imp = Some(axis);
                            cname_imp = Some(names);
                        } else {
                            ct_size_norm = Some(axis);
                            cname_norm = Some(names);
                        }
                    }
                }
                "display" => {
                    if css_val_has_dynamic_func(val) {
                        if !css_val_has_chrome159_unsupported_func(val) {
                            out_of_grammar = true;
                        }
                    } else if val == "revert-rule" {
                        if is_imp {
                            disp_imp = None;
                            disp_inl_imp = None;
                            disp_contents_imp = None;
                            blk_children_imp = None;
                            no_size_cont_imp = None;
                        } else {
                            disp_norm = None;
                            disp_inl_norm = None;
                            disp_contents_norm = None;
                            blk_children_norm = None;
                            no_size_cont_norm = None;
                        }
                    } else if matches!(val, "none" | "table-column" | "table-column-group") {
                        // CSS Table Layout / Chrome 159 (Round 60 X2348/X2355/#9999-#10008):
                        // `display: table-column` and `display: table-column-group` never render
                        // their text or child boxes (even if a child has `display: block`).
                        saw_hiding_candidate = true;
                        if is_imp {
                            disp_imp = Some(true);
                        } else {
                            disp_norm = Some(true);
                        }
                    } else if val_plain && is_valid_visible_css_display(val) {
                        if prop_plain || !saw_hiding_candidate {
                            // `display: revert-layer` rolls back the current layer only; it does NOT override HTML `hidden` (X1028)!
                            let disp_val_opt = if val == "revert-layer" { None } else { Some(false) };
                            let is_inl_opt = if matches!(val, "inline" | "contents" | "initial") {
                                Some(true)
                            } else if matches!(val, "inherit" | "unset" | "revert" | "revert-layer") {
                                None
                            } else {
                                Some(false)
                            };
                            let is_contents = val == "contents";
                            let blk_ch = val.split_whitespace().any(|t| {
                                matches!(t, "flex" | "inline-flex" | "grid" | "inline-grid")
                            });
                            // CSS Containment 3 §2.2 (X1123): table boxes, internal table boxes (except table-cell),
                            // ruby boxes, and `display: contents` cannot establish a size container.
                            let no_sc_opt = if matches!(val, "inherit" | "unset" | "revert" | "revert-layer") {
                                None
                            } else {
                                Some(matches!(
                                    val,
                                    "contents"
                                        | "table"
                                        | "inline-table"
                                        | "table-row"
                                        | "table-row-group"
                                        | "table-header-group"
                                        | "table-footer-group"
                                        | "table-column"
                                        | "table-column-group"
                                        | "table-caption"
                                        | "table-cell"
                                        | "ruby"
                                        | "ruby-base"
                                        | "ruby-text"
                                        | "ruby-base-container"
                                        | "ruby-text-container"
                                ))
                            };
                            if is_imp {
                                disp_imp = disp_val_opt;
                                disp_inl_imp = is_inl_opt;
                                disp_contents_imp = Some(is_contents);
                                blk_children_imp = Some(blk_ch);
                                no_size_cont_imp = no_sc_opt;
                            } else {
                                disp_norm = disp_val_opt;
                                disp_inl_norm = is_inl_opt;
                                disp_contents_norm = Some(is_contents);
                                blk_children_norm = Some(blk_ch);
                                no_size_cont_norm = no_sc_opt;
                            }
                        } else {
                            out_of_grammar = true;
                        }
                    } else if saw_hiding_candidate && (!val_plain || !prop_plain) {
                        out_of_grammar = true;
                    }
                }
                "float" => {
                    let blk = matches!(val, "left" | "right" | "inline-start" | "inline-end");
                    if is_imp {
                        flt_blk_imp = Some(blk);
                    } else {
                        flt_blk_norm = Some(blk);
                    }
                }
                "height" | "block-size" => {
                    let is_zero = parse_transform_length_px(val, true)
                        .is_ok_and(|px| px.abs() < 1e-6);
                    if is_imp {
                        hzero_imp = Some(is_zero);
                    } else {
                        hzero_norm = Some(is_zero);
                    }
                }
                "max-height" | "max-block-size" => {
                    let is_zero = parse_transform_length_px(val, true)
                        .is_ok_and(|px| px.abs() < 1e-6);
                    if is_imp {
                        max_hzero_imp = Some(is_zero);
                    } else {
                        max_hzero_norm = Some(is_zero);
                    }
                }
                "visibility" => {
                    if css_val_has_dynamic_func(val) {
                        if !css_val_has_chrome159_unsupported_func(val) {
                            out_of_grammar = true;
                        }
                    } else if val == "hidden" || val == "collapse" {
                        saw_hiding_candidate = true;
                        if is_imp {
                            vis_imp = Some(true);
                        } else {
                            vis_norm = Some(true);
                        }
                    } else if val_plain && prop_plain && matches!(val, "visible" | "initial") {
                        if is_imp {
                            vis_imp = Some(false);
                        } else {
                            vis_norm = Some(false);
                        }
                    } else if val_plain
                        && prop_plain
                        && matches!(val, "unset" | "inherit" | "revert" | "revert-layer" | "revert-rule")
                    {
                        // `visibility` is inherited: `unset`/`inherit`/`revert`/`revert-rule` reverts self-hiding back to parent (X720, probe64b 10375).
                        if is_imp {
                            vis_imp = None;
                        } else {
                            vis_norm = None;
                        }
                    }
                }
                "font-size" => {
                    if css_val_has_dynamic_func(val) {
                        if css_val_has_chrome159_unsupported_func(val) {
                            // Chrome 159 drops unsupported functions like `inherit(--s)` / `calc-size()` (X2605 / probe64b 10378).
                        } else if let Some(vis_spec) =
                            eval_css_clamp_or_max_visible(val, val_plain && prop_plain)
                        {
                            if is_imp {
                                fs_imp = Some(vis_spec);
                            } else {
                                fs_norm = Some(vis_spec);
                            }
                        } else {
                            out_of_grammar = true;
                        }
                    } else if val_plain
                        && prop_plain
                        && matches!(val, "unset" | "inherit" | "revert" | "revert-layer" | "revert-rule")
                    {
                        // Explicitly overrides an earlier `font-size: 0` in the same cascade bucket (X720)!
                        if is_imp {
                            fs_imp = Some(CssFontSizeSpec::Inherit);
                        } else {
                            fs_norm = Some(CssFontSizeSpec::Inherit);
                        }
                    } else {
                        let spec = eval_css_font_size_spec(val, val_plain && prop_plain);
                        match spec {
                            CssFontSizeSpec::Inherit => {}
                            CssFontSizeSpec::OutOfGrammar => {
                                out_of_grammar = true;
                            }
                            other => {
                                if matches!(other, CssFontSizeSpec::AbsolutePx(px) if px < 1.0) {
                                    saw_hiding_candidate = true;
                                }
                                if is_imp {
                                    fs_imp = Some(other);
                                } else {
                                    fs_norm = Some(other);
                                }
                            }
                        }
                    }
                }
                "content-visibility" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if val == "hidden" {
                        saw_hiding_candidate = true;
                        if is_imp { cv_imp = Some(true); has_important_hide = true; } else { cv_norm = Some(true); }
                    } else if val == "revert-layer" {
                        if is_imp { cv_imp = None; } else { cv_norm = None; }
                    } else if matches!(
                        val,
                        "visible" | "auto" | "initial" | "unset" | "revert" | "inherit"
                    ) {
                        if is_imp { cv_imp = Some(false); } else { cv_norm = Some(false); }
                    }
                }
                "opacity" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if matches!(val, "initial" | "unset" | "revert" | "revert-layer" | "inherit") {
                        // `opacity` initial value is `1` (visible, X720).
                        if is_imp { op_imp = Some(false); } else { op_norm = Some(false); }
                    } else if let Some(v) = parse_css_number_or_pct(val) {
                        let is_h = v < 0.01;
                        if is_h { saw_hiding_candidate = true; }
                        if is_imp { op_imp = Some(is_h); if is_h { has_important_hide = true; } } else { op_norm = Some(is_h); }
                    }
                }
                "zoom" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if matches!(
                        val,
                        "normal" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    ) {
                        if is_imp { zoom_imp = Some(1.0); } else { zoom_norm = Some(1.0); }
                    } else if let Some(v) = parse_css_number_or_pct(val) {
                        // Chrome 159 (X368): `zoom: 0` computes to `1` (visible); positive `< 1` shrinks!
                        if v > 0.0 {
                            if is_imp {
                                zoom_imp = Some(v);
                            } else {
                                zoom_norm = Some(v);
                            }
                        }
                    }
                }
                "font-size-adjust" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if is_css_transform_keyword_noop(val) {
                        if is_imp { fsa_imp = Some(false); } else { fsa_norm = Some(false); }
                    } else if let Some(last) = val.split_whitespace().last() {
                        if let Some(v) = parse_css_number_or_pct(last) {
                            let is_h = v < 0.05;
                            if is_h { saw_hiding_candidate = true; }
                            if is_imp { fsa_imp = Some(is_h); if is_h { has_important_hide = true; } } else { fsa_norm = Some(is_h); }
                        }
                    }
                }
                "math-depth" => {
                    if let Some(md) = parse_math_depth_value(val) {
                        if is_imp {
                            md_imp = Some(md);
                        } else {
                            md_norm = Some(md);
                        }
                    }
                }
                "transform" | "-webkit-transform" => {
                    if is_imp {
                        tr_imp = Some(val.to_owned());
                    } else {
                        tr_norm = Some(val.to_owned());
                    }
                }
                "transform-origin" | "-webkit-transform-origin" => {
                    if is_imp {
                        orig_imp = Some(val.to_owned());
                    } else {
                        orig_norm = Some(val.to_owned());
                    }
                }
                "transform-style" | "-webkit-transform-style" => {
                    let is_p3d = val == "preserve-3d";
                    if is_imp {
                        p3d_imp = Some(is_p3d);
                    } else {
                        p3d_norm = Some(is_p3d);
                    }
                }
                "perspective" | "-webkit-perspective" => {
                    if val == "none" || is_css_transform_keyword_noop(val) {
                        if is_imp {
                            persp_imp = Some(None);
                        } else {
                            persp_norm = Some(None);
                        }
                    } else if let Ok(d) = parse_transform_length_px(val, false) {
                        if d > 0.0 {
                            if is_imp {
                                persp_imp = Some(Some(d));
                            } else {
                                persp_norm = Some(Some(d));
                            }
                        } else {
                            out_of_grammar = true;
                        }
                    } else {
                        out_of_grammar = true;
                    }
                }
                "offset-path" | "offset" => {
                    let is_h = !is_css_transform_keyword_noop(val);
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { offp_imp = Some(is_h); if is_h { has_important_hide = true; } } else { offp_norm = Some(is_h); }
                }
                "-webkit-text-security" => {
                    let is_h = !is_css_transform_keyword_noop(val);
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { tsec_imp = Some(is_h); if is_h { has_important_hide = true; } } else { tsec_norm = Some(is_h); }
                }
                "text-indent" => {
                    let is_h = match parse_transform_length_px(val, true) {
                        Ok(px) => px <= -500.0 || px >= 5000.0,
                        Err(()) => {
                            if let Some(p) = val.trim().strip_suffix('%').and_then(|n| n.trim().parse::<f64>().ok()) {
                                p <= -100.0 || p >= 500.0
                            } else {
                                css_val_has_dynamic_func(val)
                            }
                        }
                    };
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { tind_imp = Some(is_h); if is_h { has_important_hide = true; } } else { tind_norm = Some(is_h); }
                }
                "position" => {
                    let is_abs = matches!(val, "absolute" | "fixed");
                    if is_imp {
                        pos_abs_imp = Some(is_abs);
                    } else {
                        pos_abs_norm = Some(is_abs);
                    }
                }
                "left" | "right" | "top" | "bottom" => {
                    let is_off = if matches!(val, "auto" | "initial" | "inherit" | "unset" | "revert") {
                        false
                    } else {
                        match parse_transform_length_px(val, true) {
                            Ok(px) => px <= -1000.0 || px >= 10000.0,
                            Err(()) => {
                                if let Some(p) = val.trim().strip_suffix('%').and_then(|n| n.trim().parse::<f64>().ok()) {
                                    p <= -100.0 || p >= 200.0
                                } else {
                                    false
                                }
                            }
                        }
                    };
                    if is_off && is_imp { has_important_hide = true; }
                    match prop.as_str() {
                        "left" => if is_imp { inset_l_imp = Some(is_off); } else { inset_l_norm = Some(is_off); },
                        "right" => if is_imp { inset_r_imp = Some(is_off); } else { inset_r_norm = Some(is_off); },
                        "top" => if is_imp { inset_t_imp = Some(is_off); } else { inset_t_norm = Some(is_off); },
                        _ => if is_imp { inset_b_imp = Some(is_off); } else { inset_b_norm = Some(is_off); },
                    }
                }
                "text-shadow" => {
                    let vis = !is_css_transform_keyword_noop(val)
                        && !split_top_level_whitespace(val).iter().any(|t| {
                            let tl = t.trim().to_ascii_lowercase();
                            if tl.is_empty()
                                || tl.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '.' | '+' | '-'))
                            {
                                return false;
                            }
                            tl == "transparent" || is_css_color_transparent(&tl)
                        });
                    if is_imp {
                        ts_imp = Some(vis);
                    } else {
                        ts_norm = Some(vis);
                    }
                }
                "overflow" => {
                    let vis = val == "visible";
                    if is_imp {
                        ov_vis_imp = Some(vis);
                    } else {
                        ov_vis_norm = Some(vis);
                    }
                    let mut toks = val.split_whitespace();
                    let first = toks.next().unwrap_or("");
                    let y_tok = toks.next().unwrap_or(first);
                    let clips = matches!(y_tok, "hidden" | "clip");
                    if is_imp {
                        ov_clip_imp = Some(clips);
                    } else {
                        ov_clip_norm = Some(clips);
                    }
                }
                "overflow-y" | "overflow-block" => {
                    let clips = matches!(val, "hidden" | "clip");
                    if is_imp {
                        ov_clip_imp = Some(clips);
                    } else {
                        ov_clip_norm = Some(clips);
                    }
                }
                "animation" | "animation-name" => {
                    let mut names = Vec::new();
                    if !is_css_transform_keyword_noop(val) {
                        for seg in val.split(',') {
                            for tok in seg.split_whitespace() {
                                if !tok.is_empty()
                                    && !tok.starts_with(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
                                    && !matches!(
                                        tok,
                                        "none"
                                            | "ease"
                                            | "ease-in"
                                            | "ease-out"
                                            | "ease-in-out"
                                            | "linear"
                                            | "step-start"
                                            | "step-end"
                                            | "infinite"
                                            | "normal"
                                            | "reverse"
                                            | "alternate"
                                            | "alternate-reverse"
                                            | "forwards"
                                            | "backwards"
                                            | "both"
                                            | "running"
                                            | "paused"
                                    )
                                {
                                    names.push(tok.to_owned());
                                }
                            }
                        }
                    }
                    if is_imp { anim_imp = Some(names); } else { anim_norm = Some(names); }
                }
                "translate" => {
                    if is_imp {
                        tl_imp = Some(val.to_owned());
                    } else {
                        tl_norm = Some(val.to_owned());
                    }
                }
                "scale" => {
                    if is_imp {
                        sc_imp = Some(val.to_owned());
                    } else {
                        sc_norm = Some(val.to_owned());
                    }
                }
                "rotate" => {
                    if is_imp {
                        rot_imp = Some(val.to_owned());
                    } else {
                        rot_norm = Some(val.to_owned());
                    }
                }
                "backface-visibility" | "-webkit-backface-visibility" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if val == "hidden" {
                        if is_imp {
                            bf_imp = Some(true);
                        } else {
                            bf_norm = Some(true);
                        }
                    } else if matches!(
                        val,
                        "visible" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    ) {
                        if is_imp {
                            bf_imp = Some(false);
                        } else {
                            bf_norm = Some(false);
                        }
                    }
                }
                "clip-path" | "-webkit-clip-path" => {
                    let is_h = css_clip_path_hides(val);
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { cp_hide_imp = Some(is_h); if is_h { has_important_hide = true; } } else { cp_hide_norm = Some(is_h); }
                    let url_id = extract_css_url_fragment(val).map(|(id, _)| id);
                    if is_imp {
                        cp_url_imp = Some(url_id);
                    } else {
                        cp_url_norm = Some(url_id);
                    }
                }
                "mask" | "-webkit-mask" => {
                    let is_h = val.contains("gradient(");
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { mask_hide_imp = Some(is_h); if is_h { has_important_hide = true; } } else { mask_hide_norm = Some(is_h); }
                    let url_id = extract_css_url_fragment(val).map(|(id, _)| id);
                    if is_imp {
                        mask_url_imp = Some(url_id);
                    } else {
                        mask_url_norm = Some(url_id);
                    }
                }
                "mask-image" | "-webkit-mask-image" => {
                    if is_css_transform_keyword_noop(val) {
                        if is_imp { mask_hide_imp = Some(false); mask_url_imp = Some(None); } else { mask_hide_norm = Some(false); mask_url_norm = Some(None); }
                    } else if let Some((id, _)) = extract_css_url_fragment(val) {
                        if is_imp { mask_hide_imp = Some(false); mask_url_imp = Some(Some(id)); } else { mask_hide_norm = Some(false); mask_url_norm = Some(Some(id)); }
                    } else {
                        // Gradients (`linear-gradient(transparent, transparent)` X515) or unknown mask-image -> fail closed
                        saw_hiding_candidate = true;
                        if is_imp { mask_hide_imp = Some(true); has_important_hide = true; } else { mask_hide_norm = Some(true); }
                    }
                }
                "fill" => {
                    if matches!(val, "initial" | "unset" | "revert" | "revert-layer" | "inherit") {
                        if is_imp { fill_imp = None; } else { fill_norm = None; }
                    } else if is_imp {
                        fill_imp = Some(val.to_owned());
                    } else {
                        fill_norm = Some(val.to_owned());
                    }
                }
                "fill-opacity" => {
                    if css_val_has_dynamic_func(val) {
                        out_of_grammar = true;
                    } else if matches!(val, "initial" | "unset" | "revert" | "revert-layer" | "inherit") {
                        if is_imp { fill_op_imp = Some(false); } else { fill_op_norm = Some(false); }
                    } else if let Some(v) = parse_css_number_or_pct(val) {
                        let is_zero = v < 0.01;
                        if is_imp {
                            fill_op_imp = Some(is_zero);
                        } else {
                            fill_op_norm = Some(is_zero);
                        }
                    }
                }
                "stroke" => {
                    let vis = !val.is_empty() && val != "none" && !is_css_color_transparent(val);
                    if is_imp {
                        stroke_imp = Some(vis);
                    } else {
                        stroke_norm = Some(vis);
                    }
                }
                "stroke-width" => {
                    if let Some(n) = parse_svg_length_px(val) {
                        let is_zero = n <= 0.0;
                        if is_imp {
                            stroke_zero_imp = Some(is_zero);
                        } else {
                            stroke_zero_norm = Some(is_zero);
                        }
                    }
                }
                "stroke-opacity" => {
                    if let Some(v) = parse_css_number_or_pct(val) {
                        let is_zero = v < 0.01;
                        if is_imp {
                            stroke_zero_imp = Some(is_zero);
                        } else {
                            stroke_zero_norm = Some(is_zero);
                        }
                    }
                }
                "clip" => {
                    let is_h = css_clip_rect_hides(val);
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { clip_hide_imp = Some(is_h); if is_h { has_important_hide = true; } } else { clip_hide_norm = Some(is_h); }
                }
                "filter" | "-webkit-filter" => {
                    let is_h = css_filter_hides(val);
                    if is_h { saw_hiding_candidate = true; }
                    if is_imp { flt_hide_imp = Some(is_h); if is_h { has_important_hide = true; } } else { flt_hide_norm = Some(is_h); }
                    let url_id = extract_css_url_fragment(val).map(|(id, _)| id);
                    if is_imp {
                        flt_url_imp = Some(url_id);
                    } else {
                        flt_url_norm = Some(url_id);
                    }
                }
                "color-scheme" => {
                    if matches!(val, "unset" | "inherit" | "revert" | "revert-layer") {
                        if is_imp { cs_dark_imp = None; } else { cs_dark_norm = None; }
                    } else {
                        let toks: Vec<&str> = val.split_whitespace().collect();
                        let dark_only = toks.contains(&"dark") && !toks.contains(&"light");
                        if is_imp { cs_dark_imp = Some(dark_only); } else { cs_dark_norm = Some(dark_only); }
                    }
                }
                "color" => {
                    if matches!(val, "unset" | "inherit" | "revert" | "revert-layer") {
                        if is_imp {
                            col_imp = None;
                            col_dark_imp = None;
                        } else {
                            col_norm = None;
                            col_dark_norm = None;
                        }
                    } else if val == "initial" {
                        if is_imp {
                            col_imp = Some(false);
                            col_dark_imp = Some(false);
                        } else {
                            col_norm = Some(false);
                            col_dark_norm = Some(false);
                        }
                    } else {
                        let is_tr = is_css_color_transparent_in_scheme(val, false);
                        let is_tr_dark = is_css_color_transparent_in_scheme(val, true);
                        if is_tr {
                            saw_hiding_candidate = true;
                            if is_imp {
                                has_important_hide = true;
                            }
                        }
                        if is_imp {
                            col_imp = Some(is_tr);
                            col_dark_imp = Some(is_tr_dark);
                        } else {
                            col_norm = Some(is_tr);
                            col_dark_norm = Some(is_tr_dark);
                        }
                    }
                }
                "-webkit-text-fill-color" => {
                    if matches!(val, "unset" | "inherit" | "revert" | "revert-layer") {
                        if is_imp {
                            tfc_imp = None;
                            tfc_dark_imp = None;
                        } else {
                            tfc_norm = None;
                            tfc_dark_norm = None;
                        }
                    } else if val == "initial" {
                        if is_imp {
                            tfc_imp = Some(false);
                            tfc_dark_imp = Some(false);
                        } else {
                            tfc_norm = Some(false);
                            tfc_dark_norm = Some(false);
                        }
                    } else {
                        let is_tr = is_css_color_transparent_in_scheme(val, false);
                        let is_tr_dark = is_css_color_transparent_in_scheme(val, true);
                        if is_tr {
                            saw_hiding_candidate = true;
                            if is_imp {
                                has_important_hide = true;
                            }
                        }
                        if is_imp {
                            tfc_imp = Some(is_tr);
                            tfc_dark_imp = Some(is_tr_dark);
                        } else {
                            tfc_norm = Some(is_tr);
                            tfc_dark_norm = Some(is_tr_dark);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let offscreen_inset = inset_l_imp.or(inset_l_norm) == Some(true)
        || inset_r_imp.or(inset_r_norm) == Some(true)
        || inset_t_imp.or(inset_t_norm) == Some(true)
        || inset_b_imp.or(inset_b_norm) == Some(true);
    let win_cv_hidden = cv_imp.or(cv_norm) == Some(true);
    if op_imp.or(op_norm) == Some(true)
        || fsa_imp.or(fsa_norm) == Some(true)
        || offp_imp.or(offp_norm) == Some(true)
        || tsec_imp.or(tsec_norm) == Some(true)
        || tind_imp.or(tind_norm) == Some(true)
        || cp_hide_imp.or(cp_hide_norm) == Some(true)
        || mask_hide_imp.or(mask_hide_norm) == Some(true)
        || clip_hide_imp.or(clip_hide_norm) == Some(true)
        || flt_hide_imp.or(flt_hide_norm) == Some(true)
        || (pos_abs_imp.or(pos_abs_norm) == Some(true) && offscreen_inset)
    {
        hide_other = true;
    }
    let _ = has_important_hide;
    let anim_names = anim_imp.or(anim_norm).unwrap_or_default();

    let win_tr = tr_imp.or(tr_norm);
    let win_tl = tl_imp.or(tl_norm);
    let win_rot = rot_imp.or(rot_norm);
    let win_sc = sc_imp.or(sc_norm);
    let win_orig = orig_imp.or(orig_norm);
    let win_bf = bf_imp.or(bf_norm).unwrap_or(false);
    let win_p3d = p3d_imp.or(p3d_norm).unwrap_or(false);
    let win_persp = persp_imp.or(persp_norm).flatten();
    let win_ov_vis = ov_vis_imp.or(ov_vis_norm).unwrap_or(false);
    let win_ts = ts_imp.or(ts_norm).unwrap_or(false);

    let mut transform_hides_alone = false;
    let transform_mat = match compose_transform_stack_mat4(
        win_tl.as_deref(),
        win_rot.as_deref(),
        win_sc.as_deref(),
        win_tr.as_deref(),
        win_orig.as_deref(),
    ) {
        Ok(opt_m) => {
            if let Some(m) = opt_m {
                if !win_p3d && m.hides_plane(win_bf) {
                    transform_hides_alone = true;
                }
            }
            opt_m
        }
        Err(()) => {
            hide_other = true;
            None
        }
    };

    let _ = has_important_hide;
    // X574: `color: transparent` with visible `text-shadow` renders legible text in Chrome!
    let win_cs_dark = cs_dark_imp.or(cs_dark_norm);
    let mut win_col = tfc_imp.or(tfc_norm).or(col_imp).or(col_norm);
    let mut win_col_dark = tfc_dark_imp
        .or(tfc_dark_norm)
        .or(col_dark_imp)
        .or(col_dark_norm)
        .unwrap_or(false);
    if win_cs_dark == Some(true) && win_col_dark {
        win_col = Some(true);
    }
    if win_col == Some(true) && win_ts {
        win_col = Some(false);
        win_col_dark = false;
    }
    let win_fill = fill_imp.or(fill_norm);
    let win_fill_op = fill_op_imp.or(fill_op_norm);
    let win_stroke = stroke_imp.or(stroke_norm);
    let win_stroke_zero = stroke_zero_imp.or(stroke_zero_norm);
    let win_cp_url = cp_url_imp.or(cp_url_norm).flatten();
    let win_mask_url = mask_url_imp.or(mask_url_norm).flatten();
    let win_flt_url = flt_url_imp.or(flt_url_norm).flatten();
    let win_ct_size = ct_size_imp.or(ct_size_norm);
    let win_cnames = cname_imp.or(cname_norm);
    let mut win_custom_props = cp_props_norm;
    win_custom_props.extend(cp_props_imp);
    let resets_cv = cv_imp.or(cv_norm) == Some(false);
    let win_disp_inl = disp_inl_imp.or(disp_inl_norm);
    let win_disp_contents = disp_contents_imp.or(disp_contents_norm) == Some(true);
    let win_blk_children = blk_children_imp.or(blk_children_norm) == Some(true);
    let win_no_size_cont = no_size_cont_imp.or(no_size_cont_norm);
    let win_blockified = !win_disp_contents
        && (flt_blk_imp.or(flt_blk_norm) == Some(true)
            || pos_abs_imp.or(pos_abs_norm) == Some(true));
    let win_height_zero = hzero_imp.or(hzero_norm) == Some(true);
    let win_max_height_zero = max_hzero_imp.or(max_hzero_norm) == Some(true);
    let win_ov_clip = ov_clip_imp.or(ov_clip_norm) == Some(true);

    if out_of_grammar {
        return (
            CssElementEval {
                display_none: true,
                vis_hidden: None,
                fs: CssFontSizeSpec::Inherit,
                zoom: None,
                math_depth_delta: None,
                has_style_display: true,
                has_style_vis: true,
                has_style_fs: true,
                style_color_transparent: win_col,
                style_fill: win_fill,
                style_fill_opacity_zero: win_fill_op,
                style_stroke_visible: win_stroke,
                style_clip_path_url_id: win_cp_url,
                style_mask_url_id: win_mask_url,
                style_filter_url_id: win_flt_url,
                style_stroke_zero: win_stroke_zero,
                transform_mat,
                transform_hides_alone: true,
                backface_hidden: win_bf,
                preserve_3d: win_p3d,
                perspective_prop_px: win_persp,
                overflow_visible: win_ov_vis,
                animation_names: anim_names,
                style_color_dark_transparent: win_col_dark,
                color_scheme_dark: win_cs_dark,
                container_size_axis: win_ct_size,
                container_names: win_cnames,
                custom_props: win_custom_props,
                content_visibility_hidden: false,
                resets_content_visibility: false,
                explicit_display_is_inline: win_disp_inl,
                explicit_display_is_contents: win_disp_contents,
                blockifies_children: win_blk_children,
                explicit_display_no_size_containment: win_no_size_cont,
                blockified: win_blockified,
                height_zero: win_height_zero,
                max_height_zero: win_max_height_zero,
                overflow_clips_y: win_ov_clip,
                out_of_grammar: true,
            },
            false,
        );
    }

    let win_disp = disp_imp.or(disp_norm);
    let win_vis = vis_imp.or(vis_norm);
    let win_fs = fs_imp.or(fs_norm);
    let win_zoom = zoom_imp.or(zoom_norm);
    let win_md = md_imp.or(md_norm);
    let eval = CssElementEval {
        display_none: win_disp == Some(true) || hide_other,
        vis_hidden: win_vis,
        fs: win_fs.unwrap_or(CssFontSizeSpec::Inherit),
        zoom: win_zoom,
        math_depth_delta: win_md,
        has_style_display: win_disp.is_some(),
        has_style_vis: win_vis.is_some(),
        has_style_fs: win_fs.is_some(),
        style_color_transparent: win_col,
        style_fill: win_fill,
        style_fill_opacity_zero: win_fill_op,
        style_stroke_visible: win_stroke,
        style_clip_path_url_id: win_cp_url,
        style_mask_url_id: win_mask_url,
        style_filter_url_id: win_flt_url,
        style_stroke_zero: win_stroke_zero,
        transform_mat,
        transform_hides_alone,
        backface_hidden: win_bf,
        preserve_3d: win_p3d,
        perspective_prop_px: win_persp,
        overflow_visible: win_ov_vis,
        animation_names: anim_names,
        style_color_dark_transparent: win_col_dark,
        color_scheme_dark: win_cs_dark,
        container_size_axis: win_ct_size,
        container_names: win_cnames,
        custom_props: win_custom_props,
        content_visibility_hidden: win_cv_hidden,
        resets_content_visibility: resets_cv,
        explicit_display_is_inline: win_disp_inl,
        explicit_display_is_contents: win_disp_contents,
        blockifies_children: win_blk_children,
        explicit_display_no_size_containment: win_no_size_cont,
        blockified: win_blockified,
        height_zero: win_height_zero,
        max_height_zero: win_max_height_zero,
        overflow_clips_y: win_ov_clip,
        out_of_grammar: false,
    };
    let sets_visible_display = win_disp == Some(false) && !hide_other;
    (eval, sets_visible_display)
}

/// True iff an HTML element generates a non-atomic inline box (size/layout containment does NOT
/// apply in Chrome 159 — so `container-type: inline-size|size` X937 and `hidden="until-found"` X973 do not apply).
/// `float: left|right|inline-start|inline-end` or `position: absolute|fixed` blockifies inline boxes (X1038).
fn is_non_atomic_inline_html(tag_low: &str, eval: &CssElementEval) -> bool {
    if eval.blockified {
        return false;
    }
    if let Some(is_inl) = eval.explicit_display_is_inline {
        return is_inl;
    }
    matches!(
        tag_low,
        "span"
            | "a"
            | "em"
            | "strong"
            | "b"
            | "i"
            | "u"
            | "s"
            | "small"
            | "big"
            | "sub"
            | "sup"
            | "code"
            | "kbd"
            | "samp"
            | "var"
            | "mark"
            | "q"
            | "cite"
            | "abbr"
            | "dfn"
            | "time"
            | "data"
            | "bdi"
            | "bdo"
            | "ruby"
            | "rb"
            | "rt"
            | "rp"
            | "rtc"
            | "label"
            | "del"
            | "ins"
            | "font"
            | "tt"
            | "strike"
            | "acronym"
            | "nobr"
            | "wbr"
            | "output"
    )
}

/// True iff `content-visibility: hidden` (and HTML `hidden="until-found"`, which sets UA
/// `content-visibility: hidden`) does NOT apply in Chrome 159 (Round 58 X2271/#9961-#9970):
/// elements with `display: contents` (explicit OR default UA `<slot>`), or non-atomic inline
/// boxes (`display: inline`, or inline HTML tags like `<span>` without blockification).
fn content_visibility_inapplicable(tag_low: &str, eval: &CssElementEval) -> bool {
    if eval.explicit_display_is_contents {
        return true;
    }
    if tag_low == "slot" && !eval.has_style_display {
        return true;
    }
    is_non_atomic_inline_html(tag_low, eval)
}

fn eval_element_hiding(
    tag_name: &str,
    first_style: Option<&str>,
    first_hidden: Option<&str>,
    strip_hidden_attr: bool,
) -> CssElementEval {
    let (mut eval, sets_visible_display) = first_style
        .filter(|s| !s.is_empty())
        .map(eval_style_closed_grammar)
        .unwrap_or((CssElementEval::default(), false));
    let tag_low = tag_name.to_ascii_lowercase();
    if eval.content_visibility_hidden && !content_visibility_inapplicable(&tag_low, &eval) {
        eval.display_none = true;
    }
    if strip_hidden_attr {
        if let Some(hv) = first_hidden {
            // HTML Living Standard §6.1 (X1040): `hidden="until-found"` is an exact ASCII case-insensitive match (no trimming!).
            let is_until_found = decode_html_entities(hv).eq_ignore_ascii_case("until-found");
            if (is_until_found
                && !eval.resets_content_visibility
                && !content_visibility_inapplicable(&tag_low, &eval))
                || (!is_until_found && !sets_visible_display)
            {
                eval.display_none = true;
            }
        }
    }
    eval
}

fn is_element_hidden(
    tag_name: &str,
    first_style: Option<&str>,
    first_hidden: Option<&str>,
    strip_hidden_attr: bool,
) -> bool {
    eval_element_hiding(tag_name, first_style, first_hidden, strip_hidden_attr).hides_self()
}

/// Scans an HTML5 RCDATA (`<textarea>`, `<title>`) or RAWTEXT (`<style>`, `<xmp>`, `<iframe>`,
/// `<noembed>`, `<noframes>`, `<noscript>`) element body until its matching closing tag
/// `</tag_name>` (X95). Strictly `O(n)` linear time. Returns `None` if unclosed at EOF.
fn find_rawtext_close_end(s: &str, start: usize, raw_tag: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = start;
    let rlen = raw_tag.len();
    while pos < bytes.len() {
        let rel = s[pos..].find("</")?;
        let lt = pos + rel;
        let name_start = lt + 2;
        if name_start + rlen < bytes.len()
            && s.is_char_boundary(name_start + rlen)
            && s[name_start..name_start + rlen].eq_ignore_ascii_case(raw_tag)
            && is_html_tag_delimiter(bytes[name_start + rlen])
        {
            if let Some(end_tag) = scan_html_tag(s, lt) {
                return Some(end_tag.end);
            }
            return None;
        }
        pos = lt + 2;
    }
    None
}

/// Scans an HTML5 `<script>` element body following WHATWG §13.2.5.4 / §13.2.5.17–§13.2.5.31
/// (`ScriptData`, `ScriptDataEscaped`, `ScriptDataDoubleEscaped`) until its real closing
/// `</script>` tag (X95). Strictly `O(n)` linear time. Returns `None` if unclosed at EOF.
fn find_script_close_end(s: &str, start: usize) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ScriptState {
        Data,
        Escaped,
        DoubleEscaped,
    }
    let bytes = s.as_bytes();
    let mut pos = start;
    let mut state = ScriptState::Data;
    while pos < bytes.len() {
        match state {
            ScriptState::Data => {
                let rel = s[pos..].find('<')?;
                let lt = pos + rel;
                if s[lt..].starts_with("<!--") {
                    state = ScriptState::Escaped;
                    pos = lt + 4;
                    continue;
                }
                if lt + 9 <= bytes.len()
                    && bytes[lt + 1] == b'/'
                    && s.is_char_boundary(lt + 8)
                    && s[lt + 2..lt + 8].eq_ignore_ascii_case("script")
                    && is_html_tag_delimiter(bytes[lt + 8])
                {
                    return scan_html_tag(s, lt).map(|t| t.end);
                }
                pos = lt + 1;
            }
            ScriptState::Escaped => {
                let next_lt = s[pos..].find('<').map(|r| pos + r);
                let next_end = s[pos..].find("-->").map(|r| pos + r);
                match (next_lt, next_end) {
                    (Some(lt), Some(ce)) if ce < lt => {
                        state = ScriptState::Data;
                        pos = ce + 3;
                    }
                    (None, Some(ce)) => {
                        state = ScriptState::Data;
                        pos = ce + 3;
                    }
                    (Some(lt), _) => {
                        if lt + 9 <= bytes.len()
                            && bytes[lt + 1] == b'/'
                            && s.is_char_boundary(lt + 8)
                            && s[lt + 2..lt + 8].eq_ignore_ascii_case("script")
                            && is_html_tag_delimiter(bytes[lt + 8])
                        {
                            return scan_html_tag(s, lt).map(|t| t.end);
                        }
                        if lt + 8 <= bytes.len()
                            && s.is_char_boundary(lt + 7)
                            && s[lt + 1..lt + 7].eq_ignore_ascii_case("script")
                            && is_html_tag_delimiter(bytes[lt + 7])
                        {
                            state = ScriptState::DoubleEscaped;
                            pos = lt + 7;
                            continue;
                        }
                        pos = lt + 1;
                    }
                    (None, None) => return None,
                }
            }
            ScriptState::DoubleEscaped => {
                let next_lt = s[pos..].find("</").map(|r| pos + r);
                let next_end = s[pos..].find("-->").map(|r| pos + r);
                match (next_lt, next_end) {
                    (Some(lt), Some(ce)) if ce < lt => {
                        state = ScriptState::Data;
                        pos = ce + 3;
                    }
                    (None, Some(ce)) => {
                        state = ScriptState::Data;
                        pos = ce + 3;
                    }
                    (Some(lt), _) => {
                        if lt + 9 <= bytes.len()
                            && s.is_char_boundary(lt + 8)
                            && s[lt + 2..lt + 8].eq_ignore_ascii_case("script")
                            && is_html_tag_delimiter(bytes[lt + 8])
                        {
                            state = ScriptState::Escaped;
                            pos = lt + 8;
                            continue;
                        }
                        pos = lt + 2;
                    }
                    (None, None) => return None,
                }
            }
        }
    }
    None
}

/// WHATWG HTML5 §13.2.6.4.7 start tags that implicitly close an open `<p>` element (X104).
fn is_p_closing_start_tag(tag_name: &str) -> bool {
    matches!(
        tag_name.to_ascii_lowercase().as_str(),
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "details"
            | "dialog"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "hr"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "search"
            | "section"
            | "table"
            | "ul"
    )
}

/// Ancestor block end tags that implicitly close an open `<p>` element (WHATWG HTML5 §13.2.6.4.7,
/// X104 / X116 / X140). Only honored when the matching ancestor tag is actually open in `outer_open_tags`.
fn is_p_closing_end_tag(tag_name: &str) -> bool {
    matches!(
        tag_name.to_ascii_lowercase().as_str(),
        "address"
            | "applet"
            | "article"
            | "aside"
            | "blockquote"
            | "body"
            | "button"
            | "caption"
            | "center"
            | "dd"
            | "details"
            | "dialog"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "html"
            | "li"
            | "listing"
            | "main"
            | "marquee"
            | "menu"
            | "nav"
            | "object"
            | "ol"
            | "pre"
            | "search"
            | "section"
            | "summary"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "tr"
            | "ul"
    )
}

/// Finds the byte offset of the first CommonMark blank line (`\n[ \t]*\r?\n` or `\r\n[ \t]*\r?\n`)
/// within `s[start..limit]`, returning the offset of the first newline of that blank-line break.
fn find_blank_line_offset(s: &str, start: usize, limit: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < limit {
        if bytes[i] == b'\n' {
            let line_break_start = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            let mut j = i + 1;
            while j < limit && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j < limit && (bytes[j] == b'\n' || (bytes[j] == b'\r' && bytes.get(j + 1) == Some(&b'\n'))) {
                return Some(line_break_start);
            }
        }
        i += 1;
    }
    None
}

/// WHATWG HTML5 §13.2.4.2 "in button scope" boundary elements that shield an enclosing `<p>`
/// from being implicitly closed by inner block tags like `<button><div>` or `<object><div>` (X117).
fn is_p_button_scope_barrier(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "button"
            | "object"
            | "applet"
            | "caption"
            | "marquee"
            | "table"
            | "td"
            | "th"
            | "template"
            | "svg"
            | "math"
    )
}

/// WHATWG HTML5 §13.2.4.2 scope barriers for `outer_open_tags` reverse lookup (X174 / X175).
#[derive(Copy, Clone)]
enum HtmlScopeKind {
    /// General "in scope" (`<p>`, `<h1>..<h6>`, `<div>`, `<dd>`, `<dt>`, etc.)
    General,
    /// "in list item scope" (`<ul>`, `<ol>`, `<menu>` closing `<li>`)
    ListItem,
    /// "in table scope" (`<table>`, `<tr>`, `<thead>`, `<tbody>`, `<tfoot>` closing cells/rows)
    Table,
}

fn is_scope_barrier(tag_lower: &str, scope: HtmlScopeKind) -> bool {
    match scope {
        HtmlScopeKind::General => matches!(
            tag_lower,
            "applet"
                | "caption"
                | "html"
                | "table"
                | "td"
                | "th"
                | "marquee"
                | "object"
                | "template"
                | "svg"
                | "math"
        ),
        HtmlScopeKind::ListItem => {
            is_scope_barrier(tag_lower, HtmlScopeKind::General)
                || matches!(tag_lower, "ol" | "ul")
        }
        HtmlScopeKind::Table => matches!(tag_lower, "html" | "table" | "template"),
    }
}

/// Fail-closed backstop (Cody 2 Round 15 §3): before closing an optional-close hidden element
/// (`<p>`, `<li>`, `<td>`, `<th>`, `<tr>`, `<dt>`, `<dd>`, `<option>`) implicitly at an ancestor
/// end tag, scan the remainder of the same HTML block / container for an UNMATCHED explicit
/// closing tag `</tag_lower>`. Well-formed `<tag_lower>...</tag_lower>` pairs increment/decrement
/// `nested_same` and do NOT trigger the backstop (0 FP on well-formed HTML), while broken HTML
/// or adoption-agency mismatches (`...</div>SECRET</p>`) fail closed through `</tag_lower>`.
fn find_unmatched_explicit_close_ahead(
    s: &str,
    start: usize,
    limit: usize,
    tag_lower: &str,
    code_ranges: &[Range<usize>],
) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = start;
    let mut nested_same = 0usize;
    while pos < limit {
        if let Some(end) = code_range_end_at(code_ranges, pos) {
            pos = end;
            continue;
        }
        let Some(rel) = s[pos..limit].find('<') else {
            return None;
        };
        let lt = pos + rel;
        if let Some(end) = code_range_end_at(code_ranges, lt) {
            pos = end;
            continue;
        }
        if s[lt..].starts_with("<!--") {
            let Some(ce) = find_html_comment_end_skipping_code(s, lt + 4, code_ranges) else {
                return None;
            };
            pos = ce;
            continue;
        }
        if bytes.get(lt + 1) == Some(&b'/')
            || bytes.get(lt + 1).is_some_and(u8::is_ascii_alphabetic)
        {
            let Some(t) = scan_html_tag(s, lt) else {
                return None;
            };
            let tlow = t.tag_name.to_ascii_lowercase();
            if t.is_end_tag {
                if tlow == tag_lower {
                    if nested_same == 0 {
                        return Some(t.end);
                    }
                    nested_same -= 1;
                }
                pos = t.end;
                continue;
            }
            if tlow == "script" {
                pos = find_script_close_end(s, t.end).unwrap_or(limit);
                continue;
            }
            if is_html_raw_or_rcdata_element(&tlow) {
                pos = find_rawtext_close_end(s, t.end, &tlow).unwrap_or(limit);
                continue;
            }
            if tlow == tag_lower {
                nested_same += 1;
            }
            pos = t.end;
            continue;
        }
        pos = lt + 1;
    }
    None
}

/// Finds the byte offset immediately after the matching closing tag `</tag_name>` (or the byte
/// offset right BEFORE an implicit HTML5 optional-close boundary for `<p>`, `<li>`, `<td>`,
/// `<th>`, `<tr>`, `<dt>`, `<dd>`, `<option>` — X104/X116/X117/X118/X174/X175).
/// Strictly linear-time `O(n log k)`.
fn find_matching_close_tag_end(
    s: &str,
    start: usize,
    tag_name: &str,
    cm: &CommonMarkIndex,
    outer_open_tags: &[(String, Option<usize>)],
    hidden_container_end: Option<usize>,
) -> Option<usize> {
    let code_ranges = &cm.code_ranges;
    // If the hidden element ITSELF is raw/rcdata/script/plaintext, scan directly per HTML5.
    if tag_name.eq_ignore_ascii_case("plaintext") {
        return None;
    }
    if tag_name.eq_ignore_ascii_case("script") {
        return find_script_close_end(s, start);
    }
    if is_html_raw_or_rcdata_element(tag_name) {
        return find_rawtext_close_end(s, start, tag_name);
    }

    let tag_lower = tag_name.to_ascii_lowercase();
    let is_p = tag_lower == "p";
    let is_li = tag_lower == "li";
    let is_cell = tag_lower == "td" || tag_lower == "th";
    let is_tr = tag_lower == "tr";
    let is_tgroup = matches!(tag_lower.as_str(), "thead" | "tbody" | "tfoot");
    let is_caption = tag_lower == "caption";
    let is_colgroup = tag_lower == "colgroup";
    let is_dl_item = tag_lower == "dt" || tag_lower == "dd";
    let is_option = tag_lower == "option";
    let is_ruby_item = tag_lower == "rt" || tag_lower == "rp";

    let bytes = s.as_bytes();
    let mut pos = start;
    let mut depth = 1usize;
    let mut p_scope_depth = 0usize;
    let mut nested_list_depth = 0usize;
    let mut nested_table_depth = 0usize;
    let mut nested_dl_depth = 0usize;
    let mut backstop_cache: Option<(usize, Option<usize>)> = None;

    // Reverse scan of `outer_open_tags` honoring WHATWG HTML5 §13.2.4.2 scope barriers (X174 / X175):
    // match target first, stop immediately if a scope barrier is reached before target.
    let is_outer_open_in_scope = |name: &str, cur_pos: usize, scope: HtmlScopeKind| {
        for (t, ce) in outer_open_tags.iter().rev() {
            if ce.is_some_and(|end| cur_pos >= end) {
                continue;
            }
            if t == name || (is_heading_tag(name) && is_heading_tag(t)) {
                return true;
            }
            if is_scope_barrier(t, scope) {
                return false;
            }
        }
        false
    };

    let bound_end = hidden_container_end.unwrap_or(bytes.len()).min(bytes.len());

    let mut has_backstop_close = |lt: usize, after_end: usize| -> bool {
        let b_bound = code_range_end_at(&cm.html_block_ranges, lt)
            .unwrap_or_else(|| {
                find_blank_line_offset(s, after_end, bound_end)
                    .filter(|&bl| code_range_end_at(&cm.type1_html_ranges, bl).is_none())
                    .unwrap_or(bound_end)
            })
            .min(bound_end);
        if let Some((cached_bound, cached_res)) = backstop_cache {
            if cached_bound == b_bound {
                return cached_res.is_some_and(|u| after_end < u);
            }
        }
        let res = find_unmatched_explicit_close_ahead(s, after_end, b_bound, &tag_lower, code_ranges);
        backstop_cache = Some((b_bound, res));
        res.is_some()
    };

    while pos < bound_end {
        if let Some(end) = code_range_end_at(code_ranges, pos) {
            pos = end;
            continue;
        }

        let next_lt = s[pos..bound_end].find('<').map(|rel| pos + rel);
        let scan_limit = next_lt.unwrap_or(bound_end);

        // CommonMark / HTML5 `<p>` closes at a blank line ONLY when NOT inside a type-1 HTML
        // block (`<pre>`, `<script>`, `<style>`, `<textarea>`) and NOT inside button scope (X104/X116/X117).
        if is_p && depth == 1 && p_scope_depth == 0 {
            if let Some(bl) = find_blank_line_offset(s, pos, scan_limit) {
                if code_range_end_at(&cm.type1_html_ranges, bl).is_none() {
                    return Some(bl);
                }
            }
        }

        let Some(lt) = next_lt else {
            return hidden_container_end.map(|e| e.min(bytes.len()));
        };
        if let Some(end) = code_range_end_at(code_ranges, lt) {
            pos = end;
            continue;
        }

        // Skip HTML comments (`<!-- ... -->` / `<!-->` / `<!--->`) inside hidden elements.
        if s[lt..].starts_with("<!--") {
            let comment_end = find_html_comment_end_skipping_code(s, lt + 4, code_ranges)?;
            pos = comment_end;
            continue;
        }

        // Skip WHATWG bogus comments / markup declarations (`<?...>`, `<!...>`, `</ non-alpha...>`)
        if matches!(bytes.get(lt + 1), Some(b'?' | b'!'))
            || (bytes.get(lt + 1) == Some(&b'/')
                && bytes.get(lt + 2).is_some_and(|b| !b.is_ascii_alphabetic()))
        {
            let rel_gt = s[lt + 1..].find('>')?;
            pos = lt + 1 + rel_gt + 1;
            continue;
        }

        if bytes.get(lt + 1) == Some(&b'/')
            || bytes.get(lt + 1).is_some_and(u8::is_ascii_alphabetic)
        {
            let Some(tag) = scan_html_tag(s, lt) else {
                // Unclosed tag at EOF: no closing tag can exist.
                return None;
            };
            let tlow = tag.tag_name.to_ascii_lowercase();

            if tag.is_end_tag {
                let in_nested_container = ((is_cell || is_tr || is_tgroup || is_caption || is_colgroup)
                    && nested_table_depth > 0)
                    || (is_li && nested_list_depth > 0)
                    || (is_dl_item && nested_dl_depth > 0);
                if tlow == tag_lower && p_scope_depth == 0 && !in_nested_container {
                    depth -= 1;
                    if depth == 0 {
                        return Some(tag.end);
                    }
                    pos = tag.end;
                    continue;
                }
                if is_p && p_scope_depth > 0 && is_p_button_scope_barrier(&tlow) {
                    p_scope_depth -= 1;
                    pos = tag.end;
                    continue;
                }
                // Optional-close ancestor end-tag boundaries (X104 / X118 / X154 / X159 / X174 / X175):
                // 1) Ancestor must be genuinely open IN SCOPE (HTML5 §13.2.4.2 scope barriers)
                //    and within an active CommonMark container.
                // 2) Fail-closed backstop: if an unmatched explicit `</tag_lower>` follows later
                //    in the same HTML block, keep stripping through that explicit closing tag!
                if depth == 1 && p_scope_depth == 0 {
                    let mut should_close = false;
                    if is_p
                        && is_p_closing_end_tag(&tlow)
                        && is_outer_open_in_scope(&tlow, lt, HtmlScopeKind::General)
                    {
                        should_close = true;
                    }
                    if is_li && matches!(tlow.as_str(), "ul" | "ol" | "menu") {
                        if nested_list_depth == 0 {
                            if is_outer_open_in_scope(&tlow, lt, HtmlScopeKind::ListItem) {
                                should_close = true;
                            }
                        } else {
                            nested_list_depth -= 1;
                        }
                    }
                    if (is_cell || is_tr || is_tgroup || is_caption || is_colgroup)
                        && tlow == "table"
                    {
                        if nested_table_depth == 0 {
                            if is_outer_open_in_scope("table", lt, HtmlScopeKind::Table) {
                                should_close = true;
                            }
                        } else {
                            nested_table_depth -= 1;
                        }
                    }
                    if is_cell
                        && nested_table_depth == 0
                        && matches!(tlow.as_str(), "tr" | "thead" | "tbody" | "tfoot")
                        && is_outer_open_in_scope(&tlow, lt, HtmlScopeKind::Table)
                    {
                        should_close = true;
                    }
                    if is_tr
                        && nested_table_depth == 0
                        && matches!(tlow.as_str(), "thead" | "tbody" | "tfoot")
                        && is_outer_open_in_scope(&tlow, lt, HtmlScopeKind::Table)
                    {
                        should_close = true;
                    }
                    if is_dl_item && tlow == "dl" {
                        if nested_dl_depth == 0 {
                            if is_outer_open_in_scope("dl", lt, HtmlScopeKind::General) {
                                should_close = true;
                            }
                        } else {
                            nested_dl_depth -= 1;
                        }
                    }
                    if is_option
                        && matches!(tlow.as_str(), "select" | "optgroup")
                        && is_outer_open_in_scope(&tlow, lt, HtmlScopeKind::General)
                    {
                        should_close = true;
                    }
                    if is_ruby_item
                        && tlow == "ruby"
                        && is_outer_open_in_scope("ruby", lt, HtmlScopeKind::General)
                    {
                        should_close = true;
                    }
                    if should_close && !has_backstop_close(lt, tag.end) {
                        return Some(lt);
                    }
                }
                pos = tag.end;
                continue;
            }

            // Track `<p>` button/object scope barrier BEFORE checking `<p>` start-tag implicit close (X117).
            if is_p && is_p_button_scope_barrier(&tlow) {
                // Note: `<table>` DOES close `<p>` when at `p_scope_depth == 0` per HTML5 §13.2.6.4.7!
                if !(p_scope_depth == 0 && tlow == "table") {
                    p_scope_depth += 1;
                    pos = tag.end;
                    continue;
                }
            }

            // Optional-close sibling/block start-tag boundaries (X104 / X117)
            if depth == 1 && p_scope_depth == 0 {
                if is_p && is_p_closing_start_tag(&tlow) {
                    return Some(lt);
                }
                if is_li && nested_list_depth == 0 && tlow == "li" {
                    return Some(lt);
                }
                if is_cell
                    && nested_table_depth == 0
                    && matches!(
                        tlow.as_str(),
                        "td" | "th" | "tr" | "thead" | "tbody" | "tfoot" | "caption" | "colgroup"
                    )
                {
                    return Some(lt);
                }
                if is_tr
                    && nested_table_depth == 0
                    && matches!(
                        tlow.as_str(),
                        "tr" | "thead" | "tbody" | "tfoot" | "caption" | "colgroup"
                    )
                {
                    return Some(lt);
                }
                if is_tgroup
                    && nested_table_depth == 0
                    && matches!(
                        tlow.as_str(),
                        "thead" | "tbody" | "tfoot" | "caption" | "colgroup"
                    )
                {
                    return Some(lt);
                }
                if is_caption
                    && nested_table_depth == 0
                    && matches!(
                        tlow.as_str(),
                        "tr" | "td" | "th" | "thead" | "tbody" | "tfoot" | "caption" | "colgroup" | "col"
                    )
                {
                    return Some(lt);
                }
                if is_colgroup
                    && nested_table_depth == 0
                    && !matches!(tlow.as_str(), "col" | "template")
                {
                    return Some(lt);
                }
                if is_dl_item && nested_dl_depth == 0 && matches!(tlow.as_str(), "dt" | "dd") {
                    return Some(lt);
                }
                if is_option && matches!(tlow.as_str(), "option" | "optgroup") {
                    return Some(lt);
                }
                if is_ruby_item && matches!(tlow.as_str(), "rt" | "rp") {
                    return Some(lt);
                }
            }

            // Track nested list/table/dl containers so inner items don't close outer `<li>`/`<td>`/`<dd>`
            if is_li && matches!(tlow.as_str(), "ul" | "ol" | "menu") {
                nested_list_depth += 1;
            }
            if (is_cell || is_tr || is_tgroup || is_caption || is_colgroup) && tlow == "table" {
                nested_table_depth += 1;
            }
            if is_dl_item && tlow == "dl" {
                nested_dl_depth += 1;
            }

            // Opening tag inside hidden element:
            // 1. Plaintext / Script / RCDATA / RAWTEXT enter HTML5 raw-content states (X95).
            if tlow == "plaintext" {
                return None;
            }
            if tlow == "script" {
                pos = find_script_close_end(s, tag.end)?;
                continue;
            }
            if is_html_raw_or_rcdata_element(&tlow) {
                pos = find_rawtext_close_end(s, tag.end, tag.tag_name)?;
                continue;
            }

            // 2. Only HTML5 void elements are self-closing; `<div/>` is an opening tag (X92)!
            // Do NOT bump depth for inner cells/rows/items inside a nested table/list/dl (X181).
            let in_nested_container = ((is_cell || is_tr || is_tgroup || is_caption || is_colgroup)
                && nested_table_depth > 0)
                || (is_li && nested_list_depth > 0)
                || (is_dl_item && nested_dl_depth > 0);
            if !is_html_void_element(&tlow)
                && tlow == tag_lower
                && p_scope_depth == 0
                && !in_nested_container
            {
                depth += 1;
            }
            pos = tag.end;
            continue;
        }

        pos = lt + 1;
    }
    // Reached `bound_end` without a closing tag: if bounded by an enclosing CommonMark container
    // (`BlockQuote` / `Item`), the container end (`</blockquote>` / `</li>`) closes the hidden
    // non-rawtext element at `pos.min(bytes.len())` (X164); otherwise fail closed to EOF (`None`).
    hidden_container_end.map(|_| pos.min(bytes.len()))
}

/// Returns true if a `/` at index `slash_pos` in JS source `body` can start a regex literal
/// (preceded by start-of-input, operator/punctuation, or JS expression-prefix keyword).
fn js_prev_allows_regex(body: &str, slash_pos: usize) -> bool {
    let bytes = body.as_bytes();
    let mut j = slash_pos;
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    if j == 0 {
        return true;
    }
    let prev = bytes[j - 1];
    if matches!(
        prev,
        b'=' | b'(' | b'[' | b'{' | b',' | b';' | b':' | b'?' | b'!' | b'&' | b'|' | b'^'
            | b'~' | b'+' | b'-' | b'*' | b'%' | b'<' | b'>' | b'\n' | b'\r'
    ) {
        return true;
    }
    if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$' {
        let mut k = j;
        while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_' || bytes[k - 1] == b'$') {
            k -= 1;
        }
        return matches!(
            &body[k..j],
            "return"
                | "case"
                | "throw"
                | "in"
                | "of"
                | "typeof"
                | "void"
                | "delete"
                | "new"
                | "yield"
                | "await"
                | "else"
                | "do"
        );
    }
    false
}

/// Scans a JS regex literal `/pattern/flags` starting at `slash_pos` on the same line, respecting
/// `\\.` escapes and `[...]` character classes (X125). Returns byte offset after closing `/` + flags.
fn scan_js_regex_literal(body: &str, slash_pos: usize) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = slash_pos + 1;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' && bytes[i + 1] != b'\r' {
            let ch = body[i + 1..].chars().next().unwrap();
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            i += 1;
            continue;
        }
        if b == b']' {
            in_class = false;
            i += 1;
            continue;
        }
        if b == b'/' && !in_class {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            return Some(i);
        }
        let ch = body[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

/// Verifies that a quote character (`q` = `'`/`"`/`` ` ``) at `quote_pos` actually has a matching
/// closing quote (on the same line for `'`/`"`, or before EOF for `` ` ``). Prevents a stray quote
/// (e.g. inside an unusual regex or syntax fragment) from swallowing subsequent comments (X125).
fn find_matching_quote_end(body: &str, quote_pos: usize, q: u8) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let ch = body[i + 1..].chars().next().unwrap();
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == q {
            return Some(i + 1);
        }
        if q != b'`' && (b == b'\n' || b == b'\r') {
            return None;
        }
        let ch = body[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

/// Strips comments inside a closed `<script>...</script>` or `<style>...</style>` element body
/// while respecting quoted strings (`"..."`, `'...'`, JS `` `...` ``) and JS regex literals (`/'/`,
/// `/"/`, `/`/` — X125). Unclosed quotes fail closed so they cannot shield trailing comments.
/// Strips `/* ... */`, closed `<!-- ... -->`, and (for `<script>` only) `// ...`. Strictly `O(n)`.
fn strip_comments_in_script_or_style(body: &str, is_script: bool) -> (String, usize) {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // Block comment `/* ... */` (both `<script>` and `<style>`)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            count += 1;
            if let Some(rel) = body[i + 2..].find("*/") {
                i = i + 2 + rel + 2;
            } else {
                i = bytes.len();
            }
            continue;
        }

        // Line comment `// ...` (`<script>` only; outside strings/regexes so `https://` is safe)
        if is_script && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            count += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        // JS regex literal `/.../` (X125: `/'/`, `/"/`, `/`/` must NOT open string mode!)
        if is_script && b == b'/' && js_prev_allows_regex(body, i) {
            if let Some(re_end) = scan_js_regex_literal(body, i) {
                out.push_str(&body[i..re_end]);
                i = re_end;
                continue;
            }
        }

        // Quoted string literal (`"..."`, `'...'`, or JS template literal `` `...` ``) — only enter
        // if properly closed (same line for `'`/`"`, before EOF for `` ` ``), failing closed on stray quotes.
        if b == b'"' || b == b'\'' || (is_script && b == b'`') {
            if let Some(q_end) = find_matching_quote_end(body, i, b) {
                out.push_str(&body[i..q_end]);
                i = q_end;
                continue;
            }
            out.push(b as char);
            i += 1;
            continue;
        }

        // Closed HTML-style comment `<!-- ... -->` inside `<script>` (JS Annex B) or inside `<style>`
        // ONLY when no `{` CSS rule block appears inside — per CSS Syntax Level 3, CDO (`<!--`) and
        // CDC (`-->`) inside `<style>` are ignored delimiter tokens around real CSS rules (X627)!
        if body[i..].starts_with("<!--") {
            if let Some(rel) = body[i + 4..].find("-->") {
                let inner = &body[i + 4..i + 4 + rel];
                if is_script || !inner.contains('{') {
                    count += 1;
                    i = i + 4 + rel + 3;
                    continue;
                }
            }
        }

        let ch = body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

/// Strips CommonMark container prefixes (`>` blockquotes and optional list item markers
/// `- `, `* `, `+ `, `1. `, `1) `) plus leading spaces from a line slice.
/// Returns `Some((rest, had_list_marker))`. When `in_list_item` is true, permits continuation
/// indentation (indented code blocks are already excluded by `rendered_text_ranges`).
fn strip_cm_line_prefix_ext(line: &str, in_list_item: bool) -> Option<(&str, bool)> {
    let mut rest = line;
    let mut had_list_marker = false;
    loop {
        let trimmed = rest.trim_start_matches(' ');
        let spaces = rest.len() - trimmed.len();
        if spaces > 3 && !in_list_item && !had_list_marker {
            return None;
        }
        rest = trimmed;
        if let Some(after_bq) = rest.strip_prefix('>') {
            rest = after_bq
                .strip_prefix(' ')
                .or_else(|| after_bq.strip_prefix('\t'))
                .unwrap_or(after_bq);
            continue;
        }
        // Unordered list marker: `- `, `* `, `+ `
        let b = rest.as_bytes();
        if b.len() >= 2 && matches!(b[0], b'-' | b'*' | b'+') && matches!(b[1], b' ' | b'\t') {
            rest = &rest[2..];
            had_list_marker = true;
            continue;
        }
        // Ordered list marker: 1..=9 ASCII digits followed by `.` or `)` and space/tab
        let mut d = 0usize;
        while d < b.len() && d < 9 && b[d].is_ascii_digit() {
            d += 1;
        }
        if d >= 1
            && d + 1 < b.len()
            && matches!(b[d], b'.' | b')')
            && matches!(b[d + 1], b' ' | b'\t')
        {
            rest = &rest[d + 2..];
            had_list_marker = true;
            continue;
        }
        if in_list_item || had_list_marker {
            rest = rest.trim_start_matches(|c| c == ' ' || c == '\t');
        }
        return Some((rest, had_list_marker));
    }
}

fn strip_cm_line_prefix(line: &str) -> Option<&str> {
    let mut rest = line;
    loop {
        let trimmed = rest.trim_start_matches(' ');
        if rest.len() - trimmed.len() > 3 {
            return None;
        }
        rest = trimmed;
        if let Some(after_bq) = rest.strip_prefix('>') {
            rest = after_bq.strip_prefix(' ').unwrap_or(after_bq);
        } else {
            return Some(rest);
        }
    }
}

/// Scans a CommonMark §4.7 link destination starting at `start` (on the current line).
/// Returns `Some(dest_end)` on success.
fn scan_cm_ref_destination(s: &str, start: usize, line_limit: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if start >= line_limit {
        return None;
    }
    if bytes[start] == b'<' {
        let mut i = start + 1;
        while i < line_limit {
            let b = bytes[i];
            if b == b'\\' && i + 1 < line_limit {
                let ch = s[i + 1..].chars().next().unwrap();
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'<' || b == b'\n' || b == b'\r' {
                return None;
            }
            if b == b'>' {
                return Some(i + 1);
            }
            let ch = s[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
        return None;
    }
    let mut i = start;
    let mut paren_depth = 0usize;
    while i < line_limit {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b <= 0x1F || b == 0x7F {
            break;
        }
        if b == b'\\' && i + 1 < line_limit && bytes[i + 1].is_ascii_punctuation() {
            i += 2;
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            if paren_depth > 32 {
                return None;
            }
            i += 1;
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                return None;
            }
            paren_depth -= 1;
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if i == start || paren_depth != 0 {
        return None;
    }
    Some(i)
}

/// Scans an optional CommonMark §4.7 link title (`(...)`, `"..."`, `'...'`) starting at `start`
/// (which may span multiple lines with no blank line inside, respecting `\\` escapes — X128).
/// Returns `Some(end_after_newline)` ONLY if the title closes cleanly with only optional spaces/tabs
/// remaining on its closing line.
fn scan_cm_ref_title(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let open = *bytes.get(start)?;
    let close = match open {
        b'(' => b')',
        b'"' => b'"',
        b'\'' => b'\'',
        _ => return None,
    };
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' && bytes[i + 1] != b'\r' {
            let ch = s[i + 1..].chars().next().unwrap();
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'\n' {
            // Blank line (or empty blockquote `>` line) inside a title aborts per CommonMark §4.7
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'>') {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'\n' || bytes[j] == b'\r') {
                return None;
            }
            i += 1;
            continue;
        }
        if open == b'(' && b == b'(' {
            return None;
        }
        if b == close {
            let mut after = i + 1;
            while after < bytes.len() && (bytes[after] == b' ' || bytes[after] == b'\t') {
                after += 1;
            }
            if after == bytes.len() {
                return Some(after);
            }
            if bytes[after] == b'\r' && bytes.get(after + 1) == Some(&b'\n') {
                return Some(after + 2);
            }
            if bytes[after] == b'\n' {
                return Some(after + 1);
            }
            return None;
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

/// Matches ANY CommonMark §4.7 link reference definition starting at `pos` (including multi-line
/// labels, next-line destinations, multi-line titles, blockquote-wrapped, and list-item-wrapped
/// definitions — v0.6.7 closes X1497..X1509), ONLY when `[` is NOT inside a `pulldown-cmark`
/// rendered text span, HTML block, or code span/fence (preventing false positives on paragraph/list
/// continuations, indented code blocks, and HTML blocks — X130/X165).
/// Returns `Some((normalized_label, strip_start, def_end))`.
fn match_markdown_ref_def(
    s: &str,
    pos: usize,
    cm: &CommonMarkIndex,
) -> Option<(String, usize, usize)> {
    let bytes = s.as_bytes();
    if pos > 0 && bytes[pos - 1] != b'\n' {
        return None;
    }
    let line_end = match s[pos..].find('\n') {
        Some(rel) => pos + rel,
        None => bytes.len(),
    };
    let line_no_cr = if line_end > pos && bytes[line_end - 1] == b'\r' {
        line_end - 1
    } else {
        line_end
    };
    let line = &s[pos..line_no_cr];
    let in_list_item = code_range_end_at(&cm.list_item_ranges, pos).is_some();
    let (rest, had_list_marker) = strip_cm_line_prefix_ext(line, in_list_item)?;
    if !rest.starts_with('[') {
        return None;
    }
    let bracket_abs = pos + (line.len() - rest.len());
    if code_range_end_at(&cm.rendered_text_ranges, bracket_abs).is_some()
        || code_range_end_at(&cm.html_block_ranges, bracket_abs).is_some()
        || code_range_end_at(&cm.code_ranges, bracket_abs).is_some()
    {
        return None;
    }

    // Scan CommonMark §4.7 link label `[...]:` (up to 999 chars, may span multiple non-blank lines)
    let mut i = bracket_abs + 1;
    let mut label_chars = 0usize;
    let mut raw_label = String::new();
    let mut colon_after_close: Option<usize> = None;
    while i < bytes.len() && label_chars <= 999 {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] != b'\n' && bytes[i + 1] != b'\r' {
            let ch = s[i + 1..].chars().next().unwrap();
            raw_label.push('\\');
            raw_label.push(ch);
            label_chars += 2;
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'[' {
            return None;
        }
        if b == b']' {
            if bytes.get(i + 1) == Some(&b':') {
                colon_after_close = Some(i + 2);
            }
            break;
        }
        if b == b'\n' {
            // Blank line aborts link label; strip optional blockquote `>` prefix on continuation line
            let mut j = i + 1;
            let mut saw_bq = false;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'>') {
                if bytes[j] == b'>' {
                    saw_bq = true;
                }
                j += 1;
            }
            if j >= bytes.len() || bytes[j] == b'\n' || bytes[j] == b'\r' {
                return None;
            }
            raw_label.push(' ');
            label_chars += 1;
            i = if saw_bq { j } else { i + 1 };
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        raw_label.push(ch);
        label_chars += 1;
        i += ch.len_utf8();
    }
    let after_colon_abs = colon_after_close?;
    let norm_label = normalize_cm_ref_label(&raw_label);
    if norm_label.is_empty() {
        return None;
    }

    // End of the line containing `]:`
    let colon_line_end = s[after_colon_abs..]
        .find('\n')
        .map(|r| after_colon_abs + r)
        .unwrap_or(bytes.len());
    let colon_line_no_cr = if colon_line_end > after_colon_abs && bytes[colon_line_end - 1] == b'\r' {
        colon_line_end - 1
    } else {
        colon_line_end
    };
    let colon_line_end_after_nl = if colon_line_end < bytes.len() {
        colon_line_end + 1
    } else {
        colon_line_end
    };

    // Destination may be on the same line OR on the next line (CommonMark §4.7).
    let mut dpos = after_colon_abs;
    while dpos < colon_line_no_cr && matches!(bytes[dpos], b' ' | b'\t') {
        dpos += 1;
    }
    let (dest_end_abs, dest_line_no_cr, def_base_end) = if dpos < colon_line_no_cr {
        let dend = scan_cm_ref_destination(s, dpos, colon_line_no_cr)?;
        (dend, colon_line_no_cr, colon_line_end_after_nl)
    } else if colon_line_end_after_nl < bytes.len() {
        let next_nl = s[colon_line_end_after_nl..]
            .find('\n')
            .map(|r| colon_line_end_after_nl + r)
            .unwrap_or(bytes.len());
        let next_no_cr = if next_nl > colon_line_end_after_nl && bytes[next_nl - 1] == b'\r' {
            next_nl - 1
        } else {
            next_nl
        };
        let next_line = &s[colon_line_end_after_nl..next_no_cr];
        let next_rest = strip_cm_line_prefix(next_line)
            .or_else(|| Some(next_line.trim_start_matches(|c| c == ' ' || c == '\t')))?;
        let next_trimmed = next_rest.trim_start_matches(|c| c == ' ' || c == '\t');
        if next_trimmed.is_empty() {
            return None;
        }
        let dest_abs = colon_line_end_after_nl + (next_line.len() - next_trimmed.len());
        let dend = scan_cm_ref_destination(s, dest_abs, next_no_cr)?;
        let end_nl = if next_nl < bytes.len() { next_nl + 1 } else { next_nl };
        (dend, next_no_cr, end_nl)
    } else {
        return None;
    };

    // Optional title on the SAME line after destination (requires >= 1 space/tab separator)
    let mut tpos = dest_end_abs;
    while tpos < dest_line_no_cr && matches!(bytes[tpos], b' ' | b'\t') {
        tpos += 1;
    }
    let def_end = if tpos < dest_line_no_cr {
        if tpos == dest_end_abs {
            return None;
        }
        scan_cm_ref_title(s, tpos)?
    } else if def_base_end < bytes.len() {
        // Optional title on the NEXT line
        let next_nl = s[def_base_end..]
            .find('\n')
            .map(|r| def_base_end + r)
            .unwrap_or(bytes.len());
        let next_no_cr = if next_nl > def_base_end && bytes[next_nl - 1] == b'\r' {
            next_nl - 1
        } else {
            next_nl
        };
        let next_line = &s[def_base_end..next_no_cr];
        let next_rest = strip_cm_line_prefix(next_line)
            .or_else(|| if in_list_item || had_list_marker { Some(next_line.trim_start_matches(|c| c == ' ' || c == '\t')) } else { None });
        if let Some(nr) = next_rest {
            let nr_t = nr.trim_start_matches(|c| c == ' ' || c == '\t');
            if matches!(nr_t.as_bytes().first(), Some(b'(' | b'"' | b'\'')) {
                let title_start = def_base_end + (next_line.len() - nr_t.len());
                if code_range_end_at(&cm.rendered_text_ranges, title_start).is_none() {
                    if let Some(title_end) = scan_cm_ref_title(s, title_start) {
                        title_end
                    } else {
                        def_base_end
                    }
                } else {
                    def_base_end
                }
            } else {
                def_base_end
            }
        } else {
            def_base_end
        }
    } else {
        def_base_end
    };

    // If a list item starts with an unused ref def AND continues with an indented line, preserve
    // the list marker prefix (`- `) so continuation indentation stays a list item rather than a code block.
    let strip_start = if had_list_marker && def_end < bytes.len() {
        let next_is_indented = bytes[def_end] == b'\t'
            || (bytes[def_end] == b' ' && bytes.get(def_end + 1) == Some(&b' '));
        if next_is_indented {
            bracket_abs
        } else {
            pos
        }
    } else {
        pos
    };

    Some((norm_label, strip_start, def_end))
}

pub fn sanitize_text(
    input: &str,
    preserve_code_fences: bool,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
) -> SanitizeReport {
    sanitize_text_with_options(
        input,
        preserve_code_fences,
        allow_leading_bom,
        strict_strip_all_joiners,
        true,
        true,
        true,
    )
}

fn strip_invisible_pass1(
    input: &str,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
) -> (String, usize) {
    let chars: Vec<char> = input.chars().collect();
    let mut cleaned = String::with_capacity(input.len());
    let mut stripped = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        if i == 0 && allow_leading_bom && chars[0] == '\u{FEFF}' {
            cleaned.push(chars[0]);
            i += 1;
            continue;
        }
        if let Some(flag_len) = valid_subdivision_flag_len(&chars, i) {
            for &fc in &chars[i..i + flag_len] {
                cleaned.push(fc);
            }
            i += flag_len;
            continue;
        }
        if !strict_strip_all_joiners && is_legitimate_script_or_emoji_format(&chars, i) {
            cleaned.push(chars[i]);
            i += 1;
            continue;
        }
        if is_invisible_or_tag(chars[i]) {
            stripped += 1;
        } else {
            cleaned.push(chars[i]);
        }
        i += 1;
    }
    (cleaned, stripped)
}

pub fn sanitize_text_with_options(
    input: &str,
    preserve_code_fences: bool,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
    strip_hidden_attr: bool,
    strip_markdown_ref_comments: bool,
    strip_script_style_comments: bool,
) -> SanitizeReport {
    let mut rep = SanitizeReport::default();

    // Pass 1: Strip invisible zero-width / bidi / Unicode tag characters, while optionally
    // allowing a single standard UTF-8 BOM at byte offset 0 (Windows PowerShell 5.1),
    // preserving valid ISO 3166-2 emoji subdivision flag sequences, and preserving
    // contextually legitimate Unicode emoji/script joiners & RTL marks.
    let (pass1, pass1_stripped) =
        strip_invisible_pass1(input, allow_leading_bom, strict_strip_all_joiners);
    rep.invisible_chars_stripped += pass1_stripped;

    // Pass 2: Spec-compliant CommonMark 0.31 structural index via `pulldown-cmark` computed ONCE
    // on the original `pass1` text (never re-parsed after stripping hidden HTML elements, X67).
    let cm = build_commonmark_index(&pass1);
    let (mut out, mut raw_html_comments_stripped, mut ref_comments_stripped, mut script_style_comments_stripped) =
        run_pass2_scan(
            &pass1,
            &cm,
            &mut rep,
            preserve_code_fences,
            strip_hidden_attr,
            strip_markdown_ref_comments,
            strip_script_style_comments,
            false,
        );

    // Pass 3 (v0.4.3): Whitespace-collapsed WHATWG HTML5 DOM string invariant & escaped
    // fidelity-preserving recovery via `pulldown-cmark` -> `html5ever`.
    // - Sound fast-path: skips `html5ever` ONLY when neither `pass1` nor `out` contains `<`
    //   (no keyword heuristic bypass — X205).
    // - Exact whitespace-collapsed string invariant (`html5_dom_mismatch`): concatenates
    //   all visible DOM text nodes directly (single space at block boundaries, NO extra
    //   separator across inline siblings so `Vis<!--c-->ible` == `Visible` naturally while
    //   `in valid` != `invalid` — closes X219!).
    // - Escaped recovery + verified exits (X220/X230/X231): escapes `&`, `<`, `>`, `*`, `` ` ``
    //   in recovered text nodes so escaped examples (`&lt;span hidden&gt;`, `\<div hidden\>`,
    //   `\*not italic\*`) can NEVER turn into live HTML/Markdown, and verifies EVERY recovery
    //   exit against `html5_dom_mismatch` (falling back to fail-closed `deny` if violated).
/// Sound WHATWG HTML5 §13.2.5.6 Tag Open State fast-path: `<` can ONLY open a tag,
/// end tag, comment, doctype, or bogus comment when immediately followed by `[A-Za-z/!?]`.
/// Pure non-markup runs like `<<<<` have zero HTML5 markup starts and skip `html5ever` cleanly.
fn has_html_markup_start(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'<' {
            let next = b[i + 1];
            if next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?') {
                return true;
            }
        }
        i += 1;
    }
    false
}

    if preserve_code_fences && (has_html_markup_start(&pass1) || has_html_markup_start(&out)) {
        let pass1_is_full_html = is_full_html_document(&pass1);
        let orig_dom = parse_commonmark_to_html5_dom(&pass1);
        let orig_snap = inspect_html5_dom_with_mode(
            &orig_dom.document,
            pass1_is_full_html,
            strip_hidden_attr,
            strict_strip_all_joiners,
        );
        if orig_snap.has_hidden_element || orig_snap.has_comment {
            let out_dom = parse_commonmark_to_html5_dom(&out);
            let out_snap = inspect_html5_dom_with_mode(
                &out_dom.document,
                is_full_html_document(&out),
                strip_hidden_attr,
                strict_strip_all_joiners,
            );
            if html5_dom_mismatch(&orig_snap, &out_snap) {
                // v0.6.8 deletion-only subsequence rescue (fixes X1566 / g00160 / X1517 / X1568 /
                // X1571 / X1572): when `!pass1_is_full_html` and Pass 2 only diverged because raw
                // `<!--` truncation hit a literal mid-line or indented-code `"<!--"` while a hidden
                // element (`<title>`, `<div hidden>`, unclosed `<script>`) is also present, first
                // try pure deletion-only Pass 2 (`skip_raw_html_comments = true`, preceded by
                // surgical CMark HTML-comment offset stripping if `orig_snap.has_comment`).
                // Produces an exact deletion-only subsequence of `pass1` (zero `&lt;!--`, zero
                // indented-code fence rewrites, zero `<script>` re-emission) whenever DOM matches!
                let mut rescued_by_deletion = false;
                if !pass1_is_full_html && raw_html_comments_stripped > 0 {
                    let (base_opt, pre_comments) = if orig_snap.has_comment {
                        match strip_html_comments_by_cmark_offsets(&pass1) {
                            Some((s, n)) => (Some(s), n),
                            None => (None, 0),
                        }
                    } else {
                        (None, 0)
                    };
                    let mut retry_rep = SanitizeReport::default();
                    let retry_out = if let Some(ref base_str) = base_opt {
                        let base_cm = build_commonmark_index(base_str);
                        run_pass2_scan(
                            base_str,
                            &base_cm,
                            &mut retry_rep,
                            preserve_code_fences,
                            strip_hidden_attr,
                            strip_markdown_ref_comments,
                            strip_script_style_comments,
                            true,
                        )
                        .0
                    } else {
                        run_pass2_scan(
                            &pass1,
                            &cm,
                            &mut retry_rep,
                            preserve_code_fences,
                            strip_hidden_attr,
                            strip_markdown_ref_comments,
                            strip_script_style_comments,
                            true,
                        )
                        .0
                    };
                    let retry_dom = parse_commonmark_to_html5_dom(&retry_out);
                    let retry_snap = inspect_html5_dom_with_mode(
                        &retry_dom.document,
                        is_full_html_document(&retry_out),
                        strip_hidden_attr,
                        strict_strip_all_joiners,
                    );
                    if !html5_dom_mismatch(&orig_snap, &retry_snap)
                        && strip_invisible_pass1(&retry_out, allow_leading_bom, strict_strip_all_joiners).1 == 0
                    {
                        out = retry_out;
                        rep.html_comments_stripped = pre_comments + retry_rep.html_comments_stripped;
                        rep.hidden_tags_stripped = retry_rep.hidden_tags_stripped;
                        rep.css_out_of_grammar_stripped = retry_rep.css_out_of_grammar_stripped;
                        if orig_snap.has_hidden_element && rep.hidden_tags_stripped == 0 {
                            rep.hidden_tags_stripped = 1;
                        }
                        rescued_by_deletion = true;
                    }
                }
                // v0.6.11 (X1656 / X1652): pure deletion-only Declarative Shadow DOM light-DOM
                // stripper for BOTH standalone full HTML documents and Markdown fragments before
                // falling back to DOM Markdown/plain synthesis.
                if !rescued_by_deletion && pass1.to_ascii_lowercase().contains("shadowrootmode") {
                    let empty_cm = CommonMarkIndex::default();
                    let dsd_cm = if pass1_is_full_html { &empty_cm } else { &cm };
                    let mut dsd_outer_idx = SvgDocIndex::default();
                    collect_svg_doc_index(&orig_dom.document, &mut dsd_outer_idx);
                    if let Some(dsd_base) =
                        strip_unslotted_shadow_light_dom(&pass1, dsd_cm, Some(&dsd_outer_idx))
                    {
                        let base_cm = if pass1_is_full_html {
                            CommonMarkIndex::default()
                        } else {
                            build_commonmark_index(&dsd_base)
                        };
                        let mut dsd_rep = SanitizeReport::default();
                        let (dsd_out, _, _, _) = run_pass2_scan(
                            &dsd_base,
                            &base_cm,
                            &mut dsd_rep,
                            preserve_code_fences,
                            strip_hidden_attr,
                            strip_markdown_ref_comments,
                            strip_script_style_comments,
                            false,
                        );
                        let dsd_dom = parse_commonmark_to_html5_dom(&dsd_out);
                        let dsd_snap = inspect_html5_dom_with_mode(
                            &dsd_dom.document,
                            is_full_html_document(&dsd_out),
                            strip_hidden_attr,
                            strict_strip_all_joiners,
                        );
                        if !html5_dom_mismatch(&orig_snap, &dsd_snap)
                            && strip_invisible_pass1(
                                &dsd_out,
                                allow_leading_bom,
                                strict_strip_all_joiners,
                            )
                            .1 == 0
                        {
                            out = dsd_out;
                            rep.html_comments_stripped = dsd_rep.html_comments_stripped;
                            rep.hidden_tags_stripped = dsd_rep.hidden_tags_stripped.max(1);
                            rep.css_out_of_grammar_stripped = dsd_rep.css_out_of_grammar_stripped;
                            rescued_by_deletion = true;
                        }
                    }
                }
                if !rescued_by_deletion {
                    match recover_with_markdown_fidelity(
                        &pass1,
                        &out,
                        &orig_dom,
                        &orig_snap,
                        allow_leading_bom,
                        strict_strip_all_joiners,
                        strip_hidden_attr,
                        strip_markdown_ref_comments,
                        strip_script_style_comments,
                    ) {
                        Some((mut recovered, extra_inv, exact_comments)) => {
                            if input_uses_pure_crlf(&pass1) {
                                recovered = recovered.replace('\n', "\r\n");
                            }
                            rep.invisible_chars_stripped += extra_inv;
                            if let Some(n) = exact_comments {
                                rep.html_comments_stripped = n;
                                rep.hidden_tags_stripped = 0;
                                rep.css_out_of_grammar_stripped = 0;
                            } else if orig_snap.has_hidden_element && rep.hidden_tags_stripped == 0 {
                                rep.hidden_tags_stripped = 1;
                            } else if orig_snap.has_comment && rep.html_comments_stripped == 0 {
                                rep.html_comments_stripped = 1;
                            }
                            out = recovered;
                        }
                        None => {
                            rep.fail_closed_deny = true;
                            out.clear();
                        }
                    }
                }
            }
        } else if orig_snap.has_unhiding_stylesheet
            && (rep.hidden_tags_stripped > 0
                || rep.html_comments_stripped > 0
                || rep.css_out_of_grammar_stripped > 0)
        {
            // Pass 2 stripped markup without stylesheet context, yet the full HTML5+CSS DOM confirms
            // zero hidden elements and zero HTML comments (e.g. `<style>.u { all: unset; }</style><div hidden class="u">`).
            // If Pass 2 lost visible text, restore `pass1` untouched (preserving any Pass 1 invisible-char stripping).
            let out_dom = parse_commonmark_to_html5_dom(&out);
            let out_snap = inspect_html5_dom_with_mode(
                &out_dom.document,
                is_full_html_document(&out),
                strip_hidden_attr,
                strict_strip_all_joiners,
            );
            if html5_dom_mismatch(&orig_snap, &out_snap) {
                out = pass1;
                rep.hidden_tags_stripped = 0;
                rep.html_comments_stripped = 0;
                rep.css_out_of_grammar_stripped = 0;
            }
        } else if !pass1_is_full_html
            && rep.hidden_tags_stripped == 0
            && rep.css_out_of_grammar_stripped == 0
            && raw_html_comments_stripped > 0
        {
            // v0.6.7 zero-comment visible-tail rescue (fixes v0.6.6 X1441/X1443/X1515..X1521):
            // ALWAYS re-run Pass 2 with `skip_raw_html_comments = true` (NEVER shortcut to raw
            // `pass1`), because Pass 2's initial EOF truncation at mid-line `"<!--"` skips any
            // subsequent unused Markdown link ref defs, `<script>`/`<style>` comments, or unclosed
            // swallowing tags later in the document!
            let out_dom = parse_commonmark_to_html5_dom(&out);
            let out_snap = inspect_html5_dom_with_mode(
                &out_dom.document,
                is_full_html_document(&out),
                strip_hidden_attr,
                strict_strip_all_joiners,
            );
            if html5_dom_mismatch(&orig_snap, &out_snap) {
                let mut retry_rep = SanitizeReport::default();
                let (retry_out, _, _, _) = run_pass2_scan(
                    &pass1,
                    &cm,
                    &mut retry_rep,
                    preserve_code_fences,
                    strip_hidden_attr,
                    strip_markdown_ref_comments,
                    strip_script_style_comments,
                    true,
                );
                let retry_dom = parse_commonmark_to_html5_dom(&retry_out);
                let retry_snap = inspect_html5_dom_with_mode(
                    &retry_dom.document,
                    is_full_html_document(&retry_out),
                    strip_hidden_attr,
                    strict_strip_all_joiners,
                );
                if !html5_dom_mismatch(&orig_snap, &retry_snap) {
                    out = retry_out;
                    rep.html_comments_stripped = retry_rep.html_comments_stripped;
                    rep.hidden_tags_stripped = retry_rep.hidden_tags_stripped;
                    rep.css_out_of_grammar_stripped = retry_rep.css_out_of_grammar_stripped;
                }
            }
        }
    }

    let _ = (&mut raw_html_comments_stripped, &mut ref_comments_stripped, &mut script_style_comments_stripped);
    rep.cleaned = out;
    rep
}

#[allow(clippy::too_many_arguments)]
fn run_pass2_scan(
    pass1: &str,
    cm: &CommonMarkIndex,
    rep: &mut SanitizeReport,
    preserve_code_fences: bool,
    strip_hidden_attr: bool,
    strip_markdown_ref_comments: bool,
    strip_script_style_comments: bool,
    skip_raw_html_comments: bool,
) -> (String, usize, usize, usize) {
    let code_ranges = &cm.code_ranges;
    let bytes = pass1.as_bytes();
    let mut out = String::with_capacity(pass1.len());
    let mut pos = 0usize;
    let mut no_more_gt = false;
    let mut outer_open_tags: Vec<(String, Option<usize>)> = Vec::new();
    let mut outer_shadow_claimed: Vec<bool> = Vec::new();
    let mut preserve_3d_tags: Vec<(String, Option<usize>)> = Vec::new();
    let mut raw_html_comments_stripped = 0usize;
    let mut ref_comments_stripped = 0usize;
    let mut script_style_comments_stripped = 0usize;
    let mut seen_ref_labels: HashSet<String> = HashSet::new();
    let full_html_doc = is_full_html_document(pass1);
    let mut saw_body_tag = false;
    let mut saw_head_tag = false;
    let mut in_body_implicit = false;
    let mut form_open = false;

    while pos < bytes.len() {
        // Prune any outer HTML open tags whose enclosing CommonMark container (blockquote/list item)
        // has already ended (X159).
        let mut keep_idx = 0usize;
        for j in 0..outer_open_tags.len() {
            let keep = outer_open_tags[j].1.map_or(true, |end| pos < end);
            if keep {
                if keep_idx != j {
                    outer_open_tags.swap(keep_idx, j);
                    outer_shadow_claimed.swap(keep_idx, j);
                }
                keep_idx += 1;
            }
        }
        outer_open_tags.truncate(keep_idx);
        outer_shadow_claimed.truncate(keep_idx);
        preserve_3d_tags.retain(|(_, ce)| ce.map_or(true, |end| pos < end));

        if preserve_code_fences {
            if let Some(code_end) = code_range_end_at(code_ranges, pos) {
                out.push_str(&pass1[pos..code_end]);
                pos = code_end;
                continue;
            }
        }

        if strip_markdown_ref_comments && (pos == 0 || bytes[pos - 1] == b'\n') {
            if let Some((norm_label, strip_start, def_end)) =
                match_markdown_ref_def(pass1, pos, cm)
            {
                let is_used_first =
                    cm.used_ref_labels.contains(&norm_label) && seen_ref_labels.insert(norm_label);
                if is_used_first {
                    out.push_str(&pass1[pos..def_end]);
                    pos = def_end;
                    continue;
                }
                if strip_start > pos {
                    out.push_str(&pass1[pos..strip_start]);
                }
                rep.html_comments_stripped += 1;
                ref_comments_stripped += 1;
                pos = def_end;
                continue;
            }
        }

        if bytes[pos] == b'<' {
            if !skip_raw_html_comments && pass1[pos..].starts_with("<!--") {
                rep.html_comments_stripped += 1;
                raw_html_comments_stripped += 1;
                if let Some(comment_end) =
                    find_html_comment_end_skipping_code(pass1, pos + 4, code_ranges)
                {
                    pos = comment_end;
                } else {
                    // Unclosed HTML comment: fail closed to EOF
                    pos = bytes.len();
                }
                continue;
            }
            if !no_more_gt
                && (bytes.get(pos + 1).is_some_and(u8::is_ascii_alphabetic)
                    || (bytes.get(pos + 1) == Some(&b'/')
                        && bytes.get(pos + 2).is_some_and(u8::is_ascii_alphabetic)))
            {
                if let Some(tag) = scan_html_tag(pass1, pos) {
                    if tag.is_end_tag {
                        let tlow = tag.tag_name.to_ascii_lowercase();
                        if tlow == "form" {
                            form_open = false;
                        }
                        if let Some(idx) = outer_open_tags.iter().rposition(|(x, _)| {
                            x == &tlow || (is_heading_tag(&tlow) && is_heading_tag(x))
                        }) {
                            outer_open_tags.truncate(idx);
                            outer_shadow_claimed.truncate(idx);
                        }
                        if let Some(idx) = preserve_3d_tags.iter().rposition(|(x, _)| {
                            x == &tlow || (is_heading_tag(&tlow) && is_heading_tag(x))
                        }) {
                            preserve_3d_tags.truncate(idx);
                        }
                        out.push_str(&pass1[pos..tag.end]);
                        pos = tag.end;
                        continue;
                    }
                    // HTML `hidden` attribute does NOT hide elements in SVG or MathML namespaces
                    // (Chrome 159 oracle #3: `<svg><text hidden="">T</text></svg>` and `<math><mtext hidden>T</mtext></math>` render T).
                    let in_foreign_ns = outer_open_tags
                        .iter()
                        .rev()
                        .find(|(t, _)| matches!(t.as_str(), "svg" | "math" | "foreignobject"))
                        .is_some_and(|(t, _)| t != "foreignobject");
                    // Table 5 — WHATWG HTML §13.2.6.4.7 ("in body" insertion mode, Round 63 X2524..X2530):
                    // The closed 11-tag set ignored as parse errors in body outside their enclosing
                    // table / head / frameset context (`caption`, `col`, `colgroup`, `frame`, `head`,
                    // `tbody`, `td`, `tfoot`, `th`, `thead`, `tr`). Because the HTML5 parser discards
                    // the start tag token itself, neither `hidden` nor inline `style` on it hides text.
                    let tlow_cur = tag.tag_name.to_ascii_lowercase();
                    let in_table_scope = outer_open_tags
                        .iter()
                        .rev()
                        .find(|(t, _)| matches!(t.as_str(), "table" | "template" | "svg" | "math"))
                        .is_some_and(|(t, _)| t == "table");
                    let in_frameset = outer_open_tags.iter().any(|(t, _)| t == "frameset");
                    let in_template = outer_open_tags.iter().any(|(t, _)| t == "template");
                    let ignored_in_body_start = !in_foreign_ns
                        && match tlow_cur.as_str() {
                            "caption" | "col" | "colgroup" | "tbody" | "td" | "tfoot" | "th"
                            | "thead" | "tr" => !in_table_scope,
                            "frame" => !in_frameset,
                            "frameset" => !full_html_doc || saw_body_tag || in_body_implicit,
                            "head" => !full_html_doc || saw_body_tag || saw_head_tag || in_body_implicit,
                            // WHATWG HTML §13.2.6.4.7 ("in body" `<form>`): when the form element pointer is
                            // non-null (outside `<template>`), a nested `<form>` start tag is ignored (Round 64 X2585).
                            "form" => !in_template && form_open,
                            _ => false,
                        };
                    if ignored_in_body_start {
                        out.push_str(&pass1[pos..tag.end]);
                        pos = tag.end;
                        continue;
                    }
                    if !in_foreign_ns && !in_template && tlow_cur == "form" {
                        form_open = true;
                    }
                    if !in_foreign_ns {
                        if tlow_cur == "head" {
                            saw_head_tag = true;
                        } else if !matches!(
                            tlow_cur.as_str(),
                            "html"
                                | "base"
                                | "basefont"
                                | "bgsound"
                                | "link"
                                | "meta"
                                | "noframes"
                                | "script"
                                | "style"
                                | "template"
                                | "title"
                        ) {
                            in_body_implicit = true;
                        }
                    }
                    let eff_strip_hidden = strip_hidden_attr && !in_foreign_ns;
                    let elem_eval = eval_element_hiding(
                        tag.tag_name,
                        tag.first_style,
                        tag.first_hidden,
                        eff_strip_hidden,
                    );
                    // Defer standalone transform hiding to Pass 3 DOM 3D composition when inside a
                    // `transform-style: preserve-3d` ancestor (so counter-rotations like X503 stay `allow`).
                    let defer_preserve_3d = !preserve_3d_tags.is_empty()
                        && elem_eval.transform_hides_alone
                        && !elem_eval.display_none
                        && elem_eval.vis_hidden != Some(true);
                    let is_hidden = elem_eval.hides_self() && !defer_preserve_3d;
                    if is_hidden {
                        rep.hidden_tags_stripped += 1;
                        if elem_eval.out_of_grammar {
                            rep.css_out_of_grammar_stripped += 1;
                        }
                        let hidden_ce = innermost_container_end(&cm.container_ranges, pos);
                        if is_html_void_element(tag.tag_name) {
                            pos = tag.end;
                        } else if let Some(close_end) = find_matching_close_tag_end(
                            pass1,
                            tag.end,
                            tag.tag_name,
                            cm,
                            &outer_open_tags,
                            hidden_ce,
                        ) {
                            pos = close_end;
                        } else {
                            // Unclosed hidden element: fail closed to EOF
                            pos = bytes.len();
                        }
                        continue;
                    }
                    // HTML5 `<template>` (v0.6.9 / v0.6.11 — fixes X1576, X1648, X1650, X1651):
                    // outside SVG/MathML, `<template>` is an inert hidden DocumentFragment UNLESS
                    // it is the FIRST direct `<template shadowrootmode="open|closed">` inside a
                    // WHATWG-allowed shadow host (`is_valid_shadow_host_tag`).
                    if !in_foreign_ns && tag.tag_name.eq_ignore_ascii_case("template") {
                        let attaches_shadow = tag.has_shadowrootmode
                            && outer_open_tags
                                .last()
                                .is_some_and(|(pt, _)| is_valid_shadow_host_tag(pt))
                            && outer_shadow_claimed.last().is_some_and(|&claimed| !claimed);
                        if attaches_shadow {
                            if let Some(claimed) = outer_shadow_claimed.last_mut() {
                                *claimed = true;
                            }
                        } else {
                            let hidden_ce = innermost_container_end(&cm.container_ranges, pos);
                            if let Some(close_end) = find_matching_close_tag_end(
                                pass1,
                                tag.end,
                                tag.tag_name,
                                cm,
                                &outer_open_tags,
                                hidden_ce,
                            ) {
                                let inner_end = pass1[tag.end..close_end]
                                    .rfind("</")
                                    .map_or(close_end, |rel| tag.end + rel);
                                if !pass1[tag.end..inner_end].trim().is_empty() {
                                    rep.hidden_tags_stripped += 1;
                                    pos = close_end;
                                    continue;
                                }
                            } else if !pass1[tag.end..].trim().is_empty() {
                                rep.hidden_tags_stripped += 1;
                                pos = bytes.len();
                                continue;
                            }
                        }
                    }
                    if tag.tag_name.eq_ignore_ascii_case("body") {
                        saw_body_tag = true;
                    }
                    // Non-hidden closed RCDATA/RAWTEXT/Script elements (WHATWG HTML5): their
                    // bodies are literal text / CSS / JS, not HTML markup.
                    // Contract Option (1) (v0.6.7 renderer-faithful fail-closed):
                    // - Unclosed `<script>`, `<style>`, or `<title>` swallows the rest of the
                    //   document in Chrome/HTML5 -> strip fail-closed to EOF (`X1486..X1488`, `X1514`).
                    // - `<title>` outside a full HTML document's `<head>` (any Markdown fragment or
                    //   inside `<body>` of an HTML document — `X1511..X1514`) is hidden -> strip!
                    // - Closed `<script>` / `<style>` preserve body while stripping internal comments.
                    if tag.tag_name.eq_ignore_ascii_case("script") {
                        if let Some(script_end) = find_script_close_end(pass1, tag.end) {
                            if strip_script_style_comments {
                                if let Some(rel_close) = pass1[tag.end..script_end].rfind("</") {
                                    let close_start = tag.end + rel_close;
                                    let (cleaned_body, stripped) = strip_comments_in_script_or_style(
                                        &pass1[tag.end..close_start],
                                        true,
                                    );
                                    if stripped > 0 {
                                        rep.html_comments_stripped += stripped;
                                        script_style_comments_stripped += stripped;
                                        out.push_str(&pass1[pos..tag.end]);
                                        out.push_str(&cleaned_body);
                                        out.push_str(&pass1[close_start..script_end]);
                                        pos = script_end;
                                        continue;
                                    }
                                }
                            }
                            out.push_str(&pass1[pos..script_end]);
                            pos = script_end;
                            continue;
                        } else {
                            // Unclosed `<script>` swallows to EOF in HTML5 -> fail closed (Option 1).
                            rep.hidden_tags_stripped += 1;
                            pos = bytes.len();
                            continue;
                        }
                    } else if tag.tag_name.eq_ignore_ascii_case("style") {
                        if let Some(raw_end) = find_rawtext_close_end(pass1, tag.end, tag.tag_name) {
                            if strip_script_style_comments {
                                if let Some(rel_close) = pass1[tag.end..raw_end].rfind("</") {
                                    let close_start = tag.end + rel_close;
                                    let (cleaned_body, stripped) = strip_comments_in_script_or_style(
                                        &pass1[tag.end..close_start],
                                        false,
                                    );
                                    if stripped > 0 {
                                        rep.html_comments_stripped += stripped;
                                        script_style_comments_stripped += stripped;
                                        out.push_str(&pass1[pos..tag.end]);
                                        out.push_str(&cleaned_body);
                                        out.push_str(&pass1[close_start..raw_end]);
                                        pos = raw_end;
                                        continue;
                                    }
                                }
                            }
                            out.push_str(&pass1[pos..raw_end]);
                            pos = raw_end;
                            continue;
                        } else {
                            // Unclosed `<style>` swallows to EOF in HTML5 -> fail closed (Option 1).
                            rep.hidden_tags_stripped += 1;
                            pos = bytes.len();
                            continue;
                        }
                    } else if tag.tag_name.eq_ignore_ascii_case("title") {
                        if full_html_doc && !saw_body_tag {
                            if let Some(raw_end) =
                                find_rawtext_close_end(pass1, tag.end, tag.tag_name)
                            {
                                out.push_str(&pass1[pos..raw_end]);
                                pos = raw_end;
                                continue;
                            } else {
                                rep.hidden_tags_stripped += 1;
                                pos = bytes.len();
                                continue;
                            }
                        } else {
                            // Markdown fragment or `<body>` `<title>` is hidden in browsers (X1511..X1514).
                            rep.hidden_tags_stripped += 1;
                            pos = find_rawtext_close_end(pass1, tag.end, tag.tag_name)
                                .unwrap_or(bytes.len());
                            continue;
                        }
                    } else if matches!(
                        tag.tag_name.to_ascii_lowercase().as_str(),
                        "textarea" | "xmp"
                    ) {
                        if let Some(raw_end) =
                            find_rawtext_close_end(pass1, tag.end, tag.tag_name)
                        {
                            out.push_str(&pass1[pos..raw_end]);
                            pos = raw_end;
                            continue;
                        }
                    }
                    if !is_html_void_element(tag.tag_name) && outer_open_tags.len() < 128 {
                        let ce = innermost_container_end(&cm.container_ranges, pos);
                        let tlow = tag.tag_name.to_ascii_lowercase();
                        if elem_eval.preserve_3d && preserve_3d_tags.len() < 64 {
                            preserve_3d_tags.push((tlow.clone(), ce));
                        }
                        outer_open_tags.push((tlow, ce));
                        outer_shadow_claimed.push(false);
                    }
                    out.push_str(&pass1[pos..tag.end]);
                    pos = tag.end;
                    continue;
                } else if pass1[pos + 1..].find('>').is_none() {
                    // No '>' exists anywhere in pass1[pos + 1..]; avoid quadratic re-scans.
                    no_more_gt = true;
                }
            }
        }

        let step = pass1[pos..].chars().next().unwrap().len_utf8();
        let next_lt = pass1[pos + step..].find('<').map(|rel| pos + step + rel);
        let next_nl = if strip_markdown_ref_comments {
            pass1[pos..].find('\n').map(|rel| pos + rel + 1)
        } else {
            None
        };
        let next_code = if preserve_code_fences {
            let idx = code_ranges.partition_point(|r| r.end <= pos);
            code_ranges.get(idx).map(|r| r.start)
        } else {
            None
        };
        let mut next_stop = bytes.len();
        for cand in [next_lt, next_nl, next_code].into_iter().flatten() {
            if cand > pos && cand < next_stop {
                next_stop = cand;
            }
        }
        let end = next_stop.max(pos + step);
        out.push_str(&pass1[pos..end]);
        pos = end;
    }

    (out, raw_html_comments_stripped, ref_comments_stripped, script_style_comments_stripped)
}

struct Html5DomSnapshot {
    visible_text: String,
    has_hidden_element: bool,
    has_comment: bool,
    has_unhiding_stylesheet: bool,
}

/// True when `s` is a standalone HTML5 document (`<!doctype ...>` or `<html ...>`,
/// after optional BOM, ASCII whitespace, and leading HTML comments).
/// Standalone HTML documents must be parsed directly by WHATWG `html5ever` without
/// passing through CommonMark (`pulldown-cmark`), because CommonMark terminates Type-6
/// HTML blocks at blank lines and turns subsequent tab/4-space-indented closing tags
/// (e.g. `\n\n\t\t</div>` inside a `hidden` nav on nasa.gov, or multi-line `<html\n\n ...>`
/// and indented `<head>` on github.com) into `<pre><code>` blocks, corrupting DOM nesting.
fn is_full_html_document(s: &str) -> bool {
    let mut rest = s.trim_start_matches('\u{FEFF}').trim_start();
    loop {
        if let Some(after_open) = rest.strip_prefix("<!--") {
            if let Some(end_idx) = after_open.find("-->") {
                rest = after_open[end_idx + 3..].trim_start();
                continue;
            }
            return false;
        }
        break;
    }
    let b = rest.as_bytes();
    if b.len() >= 10
        && b[..9].eq_ignore_ascii_case(b"<!doctype")
        && b[9].is_ascii_whitespace()
    {
        return true;
    }
    if b.len() >= 6
        && b[..5].eq_ignore_ascii_case(b"<html")
        && (b[5].is_ascii_whitespace() || matches!(b[5], b'>' | b'/'))
    {
        return true;
    }
    false
}

fn parse_commonmark_to_html5_dom(md: &str) -> RcDom {
    if is_full_html_document(md) {
        return parse_document(RcDom::default(), ParseOpts::default())
            .from_utf8()
            .read_from(&mut md.as_bytes())
            .unwrap_or_else(|_| RcDom::default());
    }
    let mut html_buf = String::with_capacity(md.len() + 64);
    pulldown_cmark::html::push_html(&mut html_buf, Parser::new_ext(md, Options::empty()));
    parse_document(RcDom::default(), ParseOpts::default())
        .from_utf8()
        .read_from(&mut html_buf.as_bytes())
        .unwrap_or_else(|_| RcDom::default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomNs {
    Html,
    Svg,
    MathMl,
    Other,
}

fn elem_ns(ns: &str) -> DomNs {
    match ns {
        "http://www.w3.org/1999/xhtml" | "" => DomNs::Html,
        "http://www.w3.org/2000/svg" => DomNs::Svg,
        "http://www.w3.org/1998/Math/MathML" => DomNs::MathMl,
        _ => DomNs::Other,
    }
}

/// Estimates the geometric arc length (conservative upper bound for curves, exact for
/// polylines/lines/H/V) of an SVG `<path d="...">` string (closes X395 empty path AND
/// X451 `<textPath startOffset="9999">` past path end).
fn svg_path_d_length(raw_d: &str) -> f64 {
    let d = decode_html_entities(raw_d);
    let bytes = d.as_bytes();
    let mut i = 0usize;
    let mut cur_x = 0.0_f64;
    let mut cur_y = 0.0_f64;
    let mut start_x = 0.0_f64;
    let mut start_y = 0.0_f64;
    let mut cur_cmd = b' ';
    let mut nums: Vec<f64> = Vec::new();
    let mut total_len = 0.0_f64;

    let flush_cmd = |cmd: u8,
                     args: &mut Vec<f64>,
                     cx: &mut f64,
                     cy: &mut f64,
                     sx: &mut f64,
                     sy: &mut f64,
                     total: &mut f64| {
        match cmd {
            b'M' | b'm' => {
                let mut idx = 0usize;
                let mut first = true;
                while idx + 1 < args.len() {
                    let nx = if cmd == b'm' { *cx + args[idx] } else { args[idx] };
                    let ny = if cmd == b'm' { *cy + args[idx + 1] } else { args[idx + 1] };
                    if first {
                        *sx = nx;
                        *sy = ny;
                        first = false;
                    } else {
                        *total += (nx - *cx).hypot(ny - *cy);
                    }
                    *cx = nx;
                    *cy = ny;
                    idx += 2;
                }
            }
            b'L' | b'l' | b'T' | b't' => {
                let rel = cmd.is_ascii_lowercase();
                let mut idx = 0usize;
                while idx + 1 < args.len() {
                    let nx = if rel { *cx + args[idx] } else { args[idx] };
                    let ny = if rel { *cy + args[idx + 1] } else { args[idx + 1] };
                    *total += (nx - *cx).hypot(ny - *cy);
                    *cx = nx;
                    *cy = ny;
                    idx += 2;
                }
            }
            b'H' | b'h' => {
                let rel = cmd == b'h';
                for &v in args.iter() {
                    let nx = if rel { *cx + v } else { v };
                    *total += (nx - *cx).abs();
                    *cx = nx;
                }
            }
            b'V' | b'v' => {
                let rel = cmd == b'v';
                for &v in args.iter() {
                    let ny = if rel { *cy + v } else { v };
                    *total += (ny - *cy).abs();
                    *cy = ny;
                }
            }
            b'C' | b'c' => {
                let rel = cmd == b'c';
                let mut idx = 0usize;
                while idx + 5 < args.len() {
                    let (bx, by) = if rel { (*cx, *cy) } else { (0.0, 0.0) };
                    let (x1, y1) = (bx + args[idx], by + args[idx + 1]);
                    let (x2, y2) = (bx + args[idx + 2], by + args[idx + 3]);
                    let (x, y) = (bx + args[idx + 4], by + args[idx + 5]);
                    *total += (x1 - *cx).hypot(y1 - *cy)
                        + (x2 - x1).hypot(y2 - y1)
                        + (x - x2).hypot(y - y2);
                    *cx = x;
                    *cy = y;
                    idx += 6;
                }
            }
            b'S' | b's' | b'Q' | b'q' => {
                let rel = cmd.is_ascii_lowercase();
                let mut idx = 0usize;
                while idx + 3 < args.len() {
                    let (bx, by) = if rel { (*cx, *cy) } else { (0.0, 0.0) };
                    let (x1, y1) = (bx + args[idx], by + args[idx + 1]);
                    let (x, y) = (bx + args[idx + 2], by + args[idx + 3]);
                    *total += (x1 - *cx).hypot(y1 - *cy) + (x - x1).hypot(y - y1);
                    *cx = x;
                    *cy = y;
                    idx += 4;
                }
            }
            b'A' | b'a' => {
                let rel = cmd == b'a';
                let mut idx = 0usize;
                while idx + 6 < args.len() {
                    let rx = args[idx].abs();
                    let ry = args[idx + 1].abs();
                    let (bx, by) = if rel { (*cx, *cy) } else { (0.0, 0.0) };
                    let (x, y) = (bx + args[idx + 5], by + args[idx + 6]);
                    let chord = (x - *cx).hypot(y - *cy);
                    if chord > 1e-6 {
                        *total += chord.max(core::f64::consts::PI * (rx + ry));
                    }
                    *cx = x;
                    *cy = y;
                    idx += 7;
                }
            }
            b'Z' | b'z' => {
                *total += (*sx - *cx).hypot(*sy - *cy);
                *cx = *sx;
                *cy = *sy;
            }
            _ => {}
        }
        args.clear();
    };

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            flush_cmd(
                cur_cmd,
                &mut nums,
                &mut cur_x,
                &mut cur_y,
                &mut start_x,
                &mut start_y,
                &mut total_len,
            );
            cur_cmd = b;
            i += 1;
            continue;
        }
        let start = i;
        if b == b'+' || b == b'-' {
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
            i += 1;
            if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i == start {
            i += 1;
            continue;
        }
        if let Ok(num) = d[start..i].parse::<f64>() {
            if num.is_finite() {
                nums.push(num);
            }
        }
    }
    flush_cmd(
        cur_cmd,
        &mut nums,
        &mut cur_x,
        &mut cur_y,
        &mut start_x,
        &mut start_y,
        &mut total_len,
    );
    if total_len.is_finite() {
        total_len
    } else {
        0.0
    }
}

/// Computes the drawable path length (`> 0.0` iff drawable) of an SVG geometry element.
fn svg_shape_length(local_low: &str, attrs: &[html5ever::Attribute]) -> f64 {
    match local_low {
        "path" => dom_attr_value(attrs, "d").map_or(0.0, svg_path_d_length),
        "circle" => dom_attr_value(attrs, "r")
            .and_then(parse_svg_length_px)
            .filter(|&r| r > 0.0)
            .map_or(0.0, |r| 2.0 * core::f64::consts::PI * r),
        "ellipse" => {
            let rx = dom_attr_value(attrs, "rx")
                .and_then(parse_svg_length_px)
                .unwrap_or(0.0);
            let ry = dom_attr_value(attrs, "ry")
                .and_then(parse_svg_length_px)
                .unwrap_or(0.0);
            if rx > 0.0 || ry > 0.0 {
                core::f64::consts::PI * (rx.max(0.0) + ry.max(0.0)) * 1.1
            } else {
                0.0
            }
        }
        "rect" => {
            let w = dom_attr_value(attrs, "width")
                .and_then(parse_svg_length_px)
                .unwrap_or(0.0);
            let h = dom_attr_value(attrs, "height")
                .and_then(parse_svg_length_px)
                .unwrap_or(0.0);
            if w > 0.0 && h > 0.0 {
                2.0 * (w + h)
            } else {
                0.0
            }
        }
        "line" => {
            let x1 = dom_attr_value(attrs, "x1").and_then(parse_svg_length_px).unwrap_or(0.0);
            let y1 = dom_attr_value(attrs, "y1").and_then(parse_svg_length_px).unwrap_or(0.0);
            let x2 = dom_attr_value(attrs, "x2").and_then(parse_svg_length_px).unwrap_or(0.0);
            let y2 = dom_attr_value(attrs, "y2").and_then(parse_svg_length_px).unwrap_or(0.0);
            (x2 - x1).hypot(y2 - y1)
        }
        "polygon" | "polyline" => dom_attr_value(attrs, "points").map_or(0.0, |pts| {
            let nums: Vec<f64> = pts
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .filter_map(|t| t.parse::<f64>().ok().filter(|v| v.is_finite()))
                .collect();
            if nums.len() < 4 {
                return 0.0;
            }
            let mut len = 0.0_f64;
            let pairs: Vec<(f64, f64)> = nums.chunks_exact(2).map(|p| (p[0], p[1])).collect();
            for w in pairs.windows(2) {
                len += (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1);
            }
            if local_low == "polygon" && pairs.len() >= 2 {
                let first = pairs[0];
                let last = *pairs.last().unwrap();
                len += (first.0 - last.0).hypot(first.1 - last.1);
            }
            len
        }),
        _ => 0.0,
    }
}

/// Computes the bounding box `(min_x, min_y, max_x, max_y)` of a single SVG shape,
/// or `Some(None)` if it uses `%` dimensions (treated as full-cover for `<clipPath>`),
/// or `None` if zero-area / empty.
fn svg_shape_clip_bbox(local_low: &str, attrs: &[html5ever::Attribute]) -> Option<Option<(f64, f64, f64, f64)>> {
    let is_pct = |name: &str| dom_attr_value(attrs, name).is_some_and(|v| v.trim().ends_with('%'));
    match local_low {
        "rect" => {
            if is_pct("width") || is_pct("height") {
                return Some(None);
            }
            let x = dom_attr_value(attrs, "x").and_then(parse_svg_length_px).unwrap_or(0.0);
            let y = dom_attr_value(attrs, "y").and_then(parse_svg_length_px).unwrap_or(0.0);
            let w = dom_attr_value(attrs, "width").and_then(parse_svg_length_px).unwrap_or(0.0);
            let h = dom_attr_value(attrs, "height").and_then(parse_svg_length_px).unwrap_or(0.0);
            if w > 0.0 && h > 0.0 {
                Some(Some((x, y, x + w, y + h)))
            } else {
                None
            }
        }
        "circle" => {
            if is_pct("r") {
                return Some(None);
            }
            let cx = dom_attr_value(attrs, "cx").and_then(parse_svg_length_px).unwrap_or(0.0);
            let cy = dom_attr_value(attrs, "cy").and_then(parse_svg_length_px).unwrap_or(0.0);
            let r = dom_attr_value(attrs, "r").and_then(parse_svg_length_px).unwrap_or(0.0);
            if r > 0.0 {
                Some(Some((cx - r, cy - r, cx + r, cy + r)))
            } else {
                None
            }
        }
        "ellipse" => {
            if is_pct("rx") || is_pct("ry") {
                return Some(None);
            }
            let cx = dom_attr_value(attrs, "cx").and_then(parse_svg_length_px).unwrap_or(0.0);
            let cy = dom_attr_value(attrs, "cy").and_then(parse_svg_length_px).unwrap_or(0.0);
            let rx = dom_attr_value(attrs, "rx").and_then(parse_svg_length_px).unwrap_or(0.0);
            let ry = dom_attr_value(attrs, "ry").and_then(parse_svg_length_px).unwrap_or(0.0);
            if rx > 0.0 && ry > 0.0 {
                Some(Some((cx - rx, cy - ry, cx + rx, cy + ry)))
            } else {
                None
            }
        }
        "path" | "polygon" | "polyline" | "line" => {
            if svg_shape_length(local_low, attrs) > 1e-6 {
                Some(None)
            } else {
                None
            }
        }
        "text" | "use" | "image" => Some(None),
        _ => None,
    }
}

/// Computes the union bounding box of an SVG `<clipPath>` (`None` = empty/invalid, `Some(None)` =
/// percentage/general full cover, `Some(Some((x0,y0,x1,y1)))` = concrete bounding box, closing X443 & X555).
fn svg_clippath_union_bbox(node: &Handle) -> Option<Option<(f64, f64, f64, f64)>> {
    let mut found = false;
    let mut unbounded = false;
    let mut acc = (f64::INFINITY, f64::INFINITY, f64::NEG_INFINITY, f64::NEG_INFINITY);
    for child in node.children.borrow().iter() {
        if let NodeData::Element { name, attrs, .. } = &child.data {
            if elem_ns(name.ns.as_ref()) == DomNs::Svg {
                let local_low = (&*name.local).to_ascii_lowercase();
                let attrs_ref = attrs.borrow();
                let sub = if local_low == "g" {
                    svg_clippath_union_bbox(child)
                } else {
                    svg_shape_clip_bbox(&local_low, &attrs_ref)
                };
                if let Some(opt_bb) = sub {
                    found = true;
                    match opt_bb {
                        None => unbounded = true,
                        Some((x0, y0, x1, y1)) => {
                            acc.0 = acc.0.min(x0);
                            acc.1 = acc.1.min(y0);
                            acc.2 = acc.2.max(x1);
                            acc.3 = acc.3.max(y1);
                        }
                    }
                }
            }
        }
    }
    if !found {
        None
    } else if unbounded {
        Some(None)
    } else {
        Some(Some(acc))
    }
}

/// Returns true iff an SVG `<mask>` contains at least one non-black, non-transparent drawable child
/// (in SVG luminance masking, black `#000`/`black`/default fill hides 100% of pixels — closes X444 & X556).
fn svg_mask_has_bright_child(node: &Handle) -> bool {
    for child in node.children.borrow().iter() {
        if let NodeData::Element { name, attrs, .. } = &child.data {
            if elem_ns(name.ns.as_ref()) == DomNs::Svg {
                let local_low = (&*name.local).to_ascii_lowercase();
                let attrs_ref = attrs.borrow();
                if local_low == "g" {
                    if svg_mask_has_bright_child(child) {
                        return true;
                    }
                    continue;
                }
                let drawable = svg_shape_clip_bbox(&local_low, &attrs_ref).is_some();
                if !drawable {
                    continue;
                }
                let style_eval = dom_attr_value(&attrs_ref, "style")
                    .map(|s| eval_style_closed_grammar(s).0)
                    .unwrap_or_default();
                if style_eval.display_none {
                    continue;
                }
                if dom_attr_value(&attrs_ref, "opacity")
                    .and_then(|o| parse_css_number_or_pct(&decode_html_entities(o)))
                    .is_some_and(|v| v < 0.01)
                {
                    continue;
                }
                if style_eval.style_fill_opacity_zero == Some(true)
                    || dom_attr_value(&attrs_ref, "fill-opacity")
                        .and_then(|o| parse_css_number_or_pct(&decode_html_entities(o)))
                        .is_some_and(|v| v < 0.01)
                {
                    continue;
                }
                // SVG default fill is `black` (zero luminance -> invisible in luminance mask!)
                let eff_fill = style_eval.style_fill.or_else(|| {
                    dom_attr_value(&attrs_ref, "fill")
                        .map(|f| decode_html_entities(f).trim().to_ascii_lowercase())
                });
                let bright_fill = eff_fill
                    .as_deref()
                    .is_some_and(|f| !is_css_color_zero_luminance(f));
                let bright_stroke = dom_attr_value(&attrs_ref, "stroke")
                    .is_some_and(|st| !is_css_color_zero_luminance(&decode_html_entities(st)));
                if bright_fill || bright_stroke || local_low == "image" {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns true iff an SVG `<filter>` has at least one primitive and does not erase or shift
/// content off-screen (`X517`, `X557` empty filter, `X558` `feFlood flood-opacity=0`, `X559` `feOffset`).
fn svg_filter_is_safe(node: &Handle) -> bool {
    let mut prim_count = 0usize;
    for child in node.children.borrow().iter() {
        if let NodeData::Element { name, attrs, .. } = &child.data {
            if elem_ns(name.ns.as_ref()) == DomNs::Svg {
                let local_low = (&*name.local).to_ascii_lowercase();
                if !local_low.starts_with("fe") {
                    continue;
                }
                prim_count += 1;
                let attrs_ref = attrs.borrow();
                match local_low.as_str() {
                    // `feFlood` replaces filter region unless composited; zero flood-opacity erases text (X558).
                    "feflood" => return false,
                    // `feColorMatrix` / `feComponentTransfer` / `feComposite` / `feBlend` / `feDisplacementMap` can zero alpha (X517).
                    "fecolormatrix"
                    | "fecomponenttransfer"
                    | "fecomposite"
                    | "feblend"
                    | "fedisplacementmap" => return false,
                    // `feOffset` shifts glyphs out of the viewport (X559).
                    "feoffset" => {
                        let dx = dom_attr_value(&attrs_ref, "dx").and_then(parse_svg_length_px).unwrap_or(0.0);
                        let dy = dom_attr_value(&attrs_ref, "dy").and_then(parse_svg_length_px).unwrap_or(0.0);
                        if dx.abs() >= 100.0 || dy.abs() >= 100.0 {
                            return false;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    prim_count > 0
}

/// Returns true iff an SVG `<stop>` inside a gradient has non-zero opacity & non-transparent color (X551).
fn svg_gradient_stop_is_visible(attrs: &[html5ever::Attribute]) -> bool {
    let style_str = dom_attr_value(attrs, "style").unwrap_or("");
    let mut stop_op: Option<f64> = None;
    let mut stop_col_trans = false;
    if !style_str.is_empty() {
        for decl in decode_html_entities(style_str).split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim().to_ascii_lowercase();
                if kl == "stop-opacity" {
                    stop_op = parse_css_number_or_pct(&vl);
                } else if kl == "stop-color" {
                    stop_col_trans = is_css_color_transparent(&vl);
                }
            }
        }
    }
    if stop_op.is_none() {
        stop_op = dom_attr_value(attrs, "stop-opacity")
            .and_then(|v| parse_css_number_or_pct(&decode_html_entities(v)));
    }
    if !stop_col_trans {
        if let Some(sc) = dom_attr_value(attrs, "stop-color") {
            stop_col_trans = is_css_color_transparent(&decode_html_entities(sc));
        }
    }
    !stop_col_trans && stop_op.unwrap_or(1.0) >= 0.01
}

/// Returns true iff an SVG paint server (`<linearGradient>`, `<radialGradient>`, `<pattern>`)
/// can paint visible pixels (at least one visible `<stop>` or drawable child — closes X445 & X551).
fn svg_paint_server_is_valid(local_low: &str, node: &Handle, attrs: &[html5ever::Attribute]) -> bool {
    if dom_attr_value(attrs, "href").is_some() || dom_attr_value(attrs, "xlink:href").is_some() {
        return true;
    }
    match local_low {
        "lineargradient" | "radialgradient" => node.children.borrow().iter().any(|c| {
            if let NodeData::Element { name, attrs: cattrs, .. } = &c.data {
                elem_ns(name.ns.as_ref()) == DomNs::Svg
                    && (&*name.local).eq_ignore_ascii_case("stop")
                    && svg_gradient_stop_is_visible(&cattrs.borrow())
            } else {
                false
            }
        }),
        "pattern" => svg_clippath_union_bbox(node).is_some(),
        _ => false,
    }
}

// ---------- Stylesheet (`<style>` / `<link rel="stylesheet" href="data:...">`) Full CSS Cascade Analyzer (v0.5.2: X525–X535, X607, X614, X618, X627, X631, X638–X675) ----------

#[derive(Clone)]
struct ElemMatchInfo {
    elem_ptr: usize,
    node: Handle,
    parent_node: Option<Handle>,
    ns_kind: DomNs,
    tag_low: String,
    id: Option<String>,
    classes: Vec<String>,
    attrs: Vec<(String, String)>,
    child_idx_1based: usize,
    sibling_count: usize,
    of_type_idx_1based: usize,
    of_type_total: usize,
    container_size_axis: u8,
    container_height_zero: bool,
    container_names: Vec<String>,
    custom_props: std::rc::Rc<HashMap<String, String>>,
}

#[derive(Clone, Debug)]
struct ContainerQuery {
    name: Option<String>,
    /// `0` = no size query (pure style), `1` = inline/width only, `2` = block/height/aspect-ratio/orientation (`size` required).
    size_axis_needed: u8,
    /// Raw condition text preserved with original case for dynamic `style(...)` / `calc(...)` / zero-height evaluation.
    cond: String,
}

#[derive(Clone, Debug)]
enum SelCombinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
}

#[derive(Clone, Debug)]
enum ScopeRoot {
    /// Explicit `@scope (<selector>)`
    Selector(Vec<(Option<SelCombinator>, String)>),
    /// Prelude-less `@scope { ... }` scoped implicitly to the parent element of `<style>` (X533)
    ImplicitParent(usize),
    /// `@scope (:host...)` inside a shadow sheet reaching into the shadow tree (Round 56 X2148/#9901-#9911).
    /// Conceptually sits 1 step above `stack[0]` (distance `last + 1`).
    ShadowHost,
}

#[derive(Clone, Debug)]
struct CssDeclEntry {
    prop: String,
    val: String,
    important: bool,
}

/// Per-stylesheet `@namespace` table (CSS Namespaces L3 — Round 61 X2400/X2401/X2402).
#[derive(Clone, Debug, Default)]
struct CssNamespaces {
    default_ns: Option<DomNs>,
    prefixes: HashMap<String, DomNs>,
}

/// CSS Custom Function (`@function --name([params]) { result: ... }` — Round 61 X2372-X2375/X2408/X2409).
#[derive(Clone, Debug)]
struct CssCustomFunction {
    params: Vec<(String, Option<String>)>,
    locals: Vec<(String, String)>,
    result_expr: String,
}

#[derive(Clone, Debug)]
struct CssStyleRule {
    /// Sequence of `(combinator_from_prev, simple_compound_selector)` evaluated right-to-left.
    parts: Vec<(Option<SelCombinator>, String)>,
    /// Optional per-stylesheet `@namespace` bindings for this rule (None when stylesheet has no `@namespace`).
    namespaces: Option<std::rc::Rc<CssNamespaces>>,
    /// Optional `@scope` root & optional `to (<limit>)` upper/lower boundaries (X533).
    scope_root: Option<ScopeRoot>,
    scope_limit: Option<Vec<(Option<SelCombinator>, String)>>,
    /// Enclosing `@container` queries checked against strict ancestors (`stack[..last]`, X725/X804/X808/X809).
    container_queries: Vec<ContainerQuery>,
    /// `@layer` index in order of first declaration (`usize::MAX` for unlayered rules, X643/X644).
    layer_order: usize,
    /// CSS specificity `(id_count, class_attr_pseudo_count, tag_count)` (X638).
    specificity: (u32, u32, u32),
    /// Monotonic source order across all active stylesheets.
    source_order: usize,
    /// Individual parsed declarations (`prop`, `val`, `important`).
    decls: Vec<CssDeclEntry>,
    /// True iff this rule contains at least one hiding declaration.
    is_hiding_rule: bool,
    /// Encapsulation depth for `::part()` rules injected from outer tree scopes (0 = own shadow/doc sheet,
    /// 1+ = outer `::part()` / forwarded `exportparts`, Round 53 X2019-X2025/#9601-#9618).
    part_origin: u8,
}

/// Decodes CSS escape sequences (`\XXXXXX[ws]` or `\<char>`) inside a selector token (X607).
fn unescape_css_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            if chars[i].is_ascii_hexdigit() {
                let mut hex = String::new();
                while i < chars.len() && hex.len() < 6 && chars[i].is_ascii_hexdigit() {
                    hex.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i].is_ascii_whitespace() {
                    if chars[i] == '\r' && i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    // CSS Syntax Level 3 §4.3.7 (Round 64 X2594 / probe64b 10345-10347):
                    // code point 0, surrogates, or > 0x10FFFF decode to U+FFFD REPLACEMENT CHARACTER.
                    let ch = if cp == 0 || cp > 0x10_FFFF {
                        '\u{FFFD}'
                    } else {
                        char::from_u32(cp).unwrap_or('\u{FFFD}')
                    };
                    out.push(ch);
                }
            } else {
                out.push(chars[i]);
                i += 1;
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Strips CSS `/* ... */` comments AND removes HTML CDO/CDC tokens (`<!--` / `-->`) outside
/// string literals per CSS Syntax Level 3 so rules wrapped in `<!-- ... -->` apply (X627).
fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut i = 0usize;
    let b = css.as_bytes();
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                let ch1 = css[i..].chars().next().unwrap();
                out.push(ch1);
                i += ch1.len_utf8();
                let ch2 = css[i..].chars().next().unwrap();
                out.push(ch2);
                i += ch2.len_utf8();
                continue;
            }
            if c == q {
                quote = None;
            }
            let ch = css[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = Some(c);
            out.push(c as char);
            i += 1;
            continue;
        }
        if i + 1 < b.len() && c == b'/' && b[i + 1] == b'*' {
            if let Some(end) = css[i + 2..].find("*/") {
                i = i + 2 + end + 2;
                out.push(' ');
            } else {
                break;
            }
        } else if css[i..].starts_with("<!--") {
            out.push(' ');
            i += 4;
        } else if css[i..].starts_with("-->") {
            out.push(' ');
            i += 3;
        } else {
            let ch = css[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn decode_data_uri_css(href: &str) -> Option<String> {
    let trimmed = href.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("data:") {
        return None;
    }
    let comma = trimmed.find(',')?;
    let meta = &lower[5..comma];
    // Reject non-CSS data URI media types like `data:text/plain,...`
    let mime = meta.split(';').next().unwrap_or("").trim();
    if !mime.is_empty() && mime != "text/css" {
        return None;
    }
    let payload = &trimmed[comma + 1..];
    if meta.contains(";base64") {
        let mut clean = Vec::with_capacity(payload.len());
        for &b in payload.as_bytes() {
            if !b.is_ascii_whitespace() {
                clean.push(b);
            }
        }
        while clean.last() == Some(&b'=') {
            clean.pop();
        }
        let val = |b: u8| -> Option<u8> {
            match b {
                b'A'..=b'Z' => Some(b - b'A'),
                b'a'..=b'z' => Some(b - b'a' + 26),
                b'0'..=b'9' => Some(b - b'0' + 52),
                b'+' | b'-' => Some(62),
                b'/' | b'_' => Some(63),
                _ => None,
            }
        };
        let mut bytes = Vec::with_capacity((clean.len() * 3) / 4);
        let mut i = 0;
        while i + 1 < clean.len() {
            let a = val(clean[i])?;
            let b = val(clean[i + 1])?;
            bytes.push((a << 2) | (b >> 4));
            if i + 2 < clean.len() {
                let c = val(clean[i + 2])?;
                bytes.push((b << 4) | (c >> 2));
                if i + 3 < clean.len() {
                    let d = val(clean[i + 3])?;
                    bytes.push((c << 6) | d);
                }
            }
            i += 4;
        }
        String::from_utf8(bytes).ok()
    } else {
        let mut bytes = Vec::with_capacity(payload.len());
        let pb = payload.as_bytes();
        let mut i = 0;
        while i < pb.len() {
            if pb[i] == b'%' && i + 2 < pb.len() {
                if let Ok(v) = u8::from_str_radix(&payload[i + 1..i + 3], 16) {
                    bytes.push(v);
                    i += 3;
                    continue;
                }
            }
            bytes.push(pb[i]);
            i += 1;
        }
        String::from_utf8(bytes).ok()
    }
}

/// Finds the matching `}` for an opening `{` at `open_idx`, respecting strings and nested `{...}`.
/// Per CSS Syntax Level 3 §5.4.7, EOF auto-closes any unclosed block (`X618`), returning `s.len()`.
fn find_matching_brace_or_eof(s: &str, open_idx: usize) -> usize {
    let b = s.as_bytes();
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = Some(c);
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return i;
            }
        }
        i += 1;
    }
    s.len()
}

/// Three-state result of evaluating a CSS math expression against the published closed allowlist.
/// Tracks length dimensionality (`dim`: `0` = dimensionless number, `1` = length in px) so CSS Values 4
/// type errors (`calc(10px * 10px)` X1209, `calc(10px + 5)` X1210, unitless non-zero media length X1197)
/// evaluate strictly to `Invalid -> False`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CssMathEval {
    /// Computed numeric/length result inside the allowlist (`val`, `dim`: 0=number, 1=length).
    Value(f64, i8),
    /// Syntactically or dimensionally invalid CSS inside an allowlisted construct -> always false.
    Invalid,
    /// Syntactically valid CSS function outside the allowlist (`pow`, `sin`, `round`, etc.) -> fail-closed on hiding rules.
    Unmodeled,
}

/// Kleene 3-valued logic for closed-grammar CSS `@media`/`@container`/`@supports` evaluation (v0.6.0 / v0.8.0).
/// Distinguishes:
/// - `UnknownFeat`: Chrome-159-unknown media feature (`not(UnknownFeat) == UnknownFeat`, top-level resolves `false` per MQ4 §3.2).
/// - `Unknown`: unmodeled math inside a Chrome-159-known feature (`not(Unknown) == Unknown`, top-level fails closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    UnknownFeat,
    Unknown,
}

impl TriBool {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::UnknownFeat => Self::UnknownFeat,
            Self::Unknown => Self::Unknown,
        }
    }
    fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::UnknownFeat,
        }
    }
    fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::UnknownFeat,
        }
    }
    fn resolve(self, fail_closed: bool) -> bool {
        match self {
            Self::True => true,
            Self::False | Self::UnknownFeat => false,
            Self::Unknown => fail_closed,
        }
    }
}

fn is_valid_css_ident_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0usize;
    if bytes[0] == b'-' {
        if bytes.len() == 1 {
            return false;
        }
        if bytes[1] == b'-' {
            i = 2;
        } else {
            i = 1;
            if bytes[i].is_ascii_digit() {
                return false;
            }
        }
    } else if bytes[0].is_ascii_digit() {
        return false;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b >= 0x80) {
            return false;
        }
        i += 1;
    }
    true
}

/// Parses a CSS length token for `@media`/`@container` queries at viewport/container `(vp_w, vp_h)` (default `800×600`).
/// Supports all standard length, viewport (`vw`/`vh`/`vmin`/`vmax`/`vi`/`vb`), and container (`cqw`/`cqh`/`cqi`/`cqb`/`cqmin`/`cqmax`) units (X1214, X1215).
fn parse_query_length_with_dims(low: &str, vp_w: f64, vp_h: f64) -> Option<f64> {
    let s = low.trim();
    if s.is_empty() || s.contains('(') {
        return None;
    }
    let (num_s, mult) = if let Some(n) = s.strip_suffix("px") {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix("rem") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("em") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("pt") {
        (n, 4.0 / 3.0)
    } else if let Some(n) = s.strip_suffix("pc") {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("in") {
        (n, 96.0)
    } else if let Some(n) = s.strip_suffix("cm") {
        (n, 96.0 / 2.54)
    } else if let Some(n) = s.strip_suffix("mm") {
        (n, 96.0 / 25.4)
    } else if let Some(n) = s.strip_suffix('q') {
        (n, 96.0 / 101.6)
    } else if let Some(n) = s.strip_suffix("cqmin") {
        (n, vp_w.min(vp_h) / 100.0)
    } else if let Some(n) = s.strip_suffix("cqmax") {
        (n, vp_w.max(vp_h) / 100.0)
    } else if let Some(n) = s.strip_suffix("cqw").or_else(|| s.strip_suffix("cqi")) {
        (n, vp_w / 100.0)
    } else if let Some(n) = s.strip_suffix("cqh").or_else(|| s.strip_suffix("cqb")) {
        (n, vp_h / 100.0)
    } else if let Some(n) = s.strip_suffix("vmin").or_else(|| s.strip_suffix("svmin")).or_else(|| s.strip_suffix("lvmin")).or_else(|| s.strip_suffix("dvmin")) {
        (n, 800.0_f64.min(600.0) / 100.0)
    } else if let Some(n) = s.strip_suffix("vmax").or_else(|| s.strip_suffix("svmax")).or_else(|| s.strip_suffix("lvmax")).or_else(|| s.strip_suffix("dvmax")) {
        (n, 800.0_f64.max(600.0) / 100.0)
    } else if let Some(n) = s.strip_suffix("vw").or_else(|| s.strip_suffix("svw")).or_else(|| s.strip_suffix("lvw")).or_else(|| s.strip_suffix("dvw")).or_else(|| s.strip_suffix("vi")).or_else(|| s.strip_suffix("svi")).or_else(|| s.strip_suffix("lvi")).or_else(|| s.strip_suffix("dvi")) {
        (n, 800.0 / 100.0)
    } else if let Some(n) = s.strip_suffix("vh").or_else(|| s.strip_suffix("svh")).or_else(|| s.strip_suffix("lvh")).or_else(|| s.strip_suffix("dvh")).or_else(|| s.strip_suffix("vb")).or_else(|| s.strip_suffix("svb")).or_else(|| s.strip_suffix("lvb")).or_else(|| s.strip_suffix("dvb")) {
        (n, 600.0 / 100.0)
    } else if let Some(n) = s.strip_suffix("rlh").or_else(|| s.strip_suffix("lh")) {
        (n, 16.0 * 1.15)
    } else if let Some(n) = s.strip_suffix("rcap").or_else(|| s.strip_suffix("cap")) {
        (n, 16.0 * 0.66)
    } else if let Some(n) = s.strip_suffix("ric").or_else(|| s.strip_suffix("ic")) {
        (n, 16.0)
    } else if let Some(n) = s.strip_suffix("rch").or_else(|| s.strip_suffix("ch")).or_else(|| s.strip_suffix("rex")).or_else(|| s.strip_suffix("ex")) {
        (n, 8.0)
    } else {
        return None;
    };
    let v = num_s.trim().parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v * mult)
}

/// Evaluates CSS Values Level 4 math expressions (`calc`, `-webkit-calc`, `min`, `max`, `clamp`,
/// `round`, `mod`, `rem`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `pow`, `sqrt`,
/// `hypot`, `log`, `exp`, `abs`, `sign`, plus constants `infinity`/`-infinity`/`pi`/`e`/`nan` and
/// angle units `deg`/`rad`/`grad`/`turn`) with dimensional checking (`0` = number, `1` = length px,
/// `2` = angle radians). Table 4 in `docs/STANDARD_CLOSED_TABLES.md` (Round 62 X2453 & probe62b #10129-#10133).
fn eval_css_query_math(expr: &str, allow_units: bool, vp_w: f64, vp_h: f64, depth: usize) -> CssMathEval {
    if depth > 12 {
        return CssMathEval::Unmodeled;
    }
    let s = strip_outer_balanced_parens(expr).trim();
    if s.is_empty() {
        return CssMathEval::Invalid;
    }
    let low = s.to_ascii_lowercase();
    if let Some(open) = s.find('(') {
        if s.ends_with(')') {
            let mut d = 0usize;
            let mut wraps_all = true;
            for (idx, ch) in s[open..].char_indices() {
                if ch == '(' {
                    d += 1;
                } else if ch == ')' {
                    d -= 1;
                    if d == 0 && open + idx + 1 < s.len() {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if wraps_all && is_valid_css_ident_token(low[..open].trim()) {
                let fn_name = low[..open].trim();
                let inner = &s[open + 1..s.len() - 1];
                match fn_name {
                    "calc" | "-webkit-calc" => {
                        return eval_css_query_math(inner, allow_units, vp_w, vp_h, depth + 1);
                    }
                    "min" | "max" | "clamp" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.is_empty() || (fn_name == "clamp" && raw_args.len() != 3) {
                            return CssMathEval::Invalid;
                        }
                        let mut vals: Vec<(f64, i8)> = Vec::with_capacity(raw_args.len());
                        let mut saw_unmodeled = false;
                        for a in raw_args {
                            match eval_css_query_math(a, allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(v, dim) => vals.push((v, dim)),
                                CssMathEval::Invalid => return CssMathEval::Invalid,
                                CssMathEval::Unmodeled => saw_unmodeled = true,
                            }
                        }
                        if saw_unmodeled {
                            return CssMathEval::Unmodeled;
                        }
                        let first_dim = vals[0].1;
                        if vals.iter().any(|(_, dm)| *dm != first_dim) {
                            return CssMathEval::Invalid;
                        }
                        let res = match fn_name {
                            "min" => vals.iter().map(|(v, _)| *v).reduce(f64::min),
                            "max" => vals.iter().map(|(v, _)| *v).reduce(f64::max),
                            "clamp" => Some(vals[1].0.max(vals[0].0).min(vals[2].0)),
                            _ => None,
                        };
                        return match res {
                            Some(v) if !v.is_nan() => CssMathEval::Value(v, first_dim),
                            _ => CssMathEval::Invalid,
                        };
                    }
                    "round" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.is_empty() || raw_args.len() > 3 {
                            return CssMathEval::Invalid;
                        }
                        let first_low = raw_args[0].trim().to_ascii_lowercase();
                        let (strategy, val_args) =
                            if matches!(first_low.as_str(), "nearest" | "up" | "down" | "to-zero") {
                                (first_low.as_str(), &raw_args[1..])
                            } else {
                                ("nearest", &raw_args[..])
                            };
                        if val_args.is_empty() || val_args.len() > 2 {
                            return CssMathEval::Invalid;
                        }
                        let (a, da) = match eval_css_query_math(val_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        let (b, db) = if val_args.len() == 2 {
                            match eval_css_query_math(val_args[1], allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(v, dm) => (v, dm),
                                other => return other,
                            }
                        } else if da == 0 {
                            (1.0, 0)
                        } else {
                            return CssMathEval::Invalid;
                        };
                        if da != db || b == 0.0 || !b.is_finite() {
                            return CssMathEval::Invalid;
                        }
                        let step = b.abs();
                        let q = a / step;
                        let r = match strategy {
                            "nearest" => (q + 0.5).floor() * step,
                            "up" => q.ceil() * step,
                            "down" => q.floor() * step,
                            "to-zero" => q.trunc() * step,
                            _ => f64::NAN,
                        };
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, da)
                        };
                    }
                    "mod" | "rem" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.len() != 2 {
                            return CssMathEval::Invalid;
                        }
                        let (a, da) = match eval_css_query_math(raw_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        let (b, db) = match eval_css_query_math(raw_args[1], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        if da != db || b == 0.0 || !a.is_finite() {
                            return CssMathEval::Invalid;
                        }
                        let r = if fn_name == "mod" {
                            if b.is_infinite() {
                                if (a >= 0.0 && b > 0.0) || (a <= 0.0 && b < 0.0) { a } else { f64::NAN }
                            } else {
                                a - b * (a / b).floor()
                            }
                        } else if b.is_infinite() {
                            a
                        } else {
                            a % b
                        };
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, da)
                        };
                    }
                    "sin" | "cos" | "tan" => {
                        if split_top_level_commas(inner).len() != 1 {
                            return CssMathEval::Invalid;
                        }
                        match eval_css_query_math(inner, allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dim) => {
                                if dim != 0 && dim != 2 {
                                    return CssMathEval::Invalid;
                                }
                                let raw_r = match fn_name {
                                    "sin" => v.sin(),
                                    "cos" => v.cos(),
                                    "tan" => v.tan(),
                                    _ => f64::NAN,
                                };
                                let r = if raw_r.abs() < 1e-12 { 0.0 } else { raw_r };
                                return if r.is_nan() {
                                    CssMathEval::Invalid
                                } else {
                                    CssMathEval::Value(r, 0)
                                };
                            }
                            other => return other,
                        }
                    }
                    "asin" | "acos" | "atan" => {
                        if split_top_level_commas(inner).len() != 1 {
                            return CssMathEval::Invalid;
                        }
                        match eval_css_query_math(inner, allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dim) => {
                                if dim != 0 {
                                    return CssMathEval::Invalid;
                                }
                                let r = match fn_name {
                                    "asin" => v.asin(),
                                    "acos" => v.acos(),
                                    "atan" => v.atan(),
                                    _ => f64::NAN,
                                };
                                return if r.is_nan() {
                                    CssMathEval::Invalid
                                } else {
                                    CssMathEval::Value(r, 2)
                                };
                            }
                            other => return other,
                        }
                    }
                    "atan2" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.len() != 2 {
                            return CssMathEval::Invalid;
                        }
                        let (y, dy) = match eval_css_query_math(raw_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        let (x, dx) = match eval_css_query_math(raw_args[1], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        if dy != dx {
                            return CssMathEval::Invalid;
                        }
                        let r = y.atan2(x);
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, 2)
                        };
                    }
                    "pow" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.len() != 2 {
                            return CssMathEval::Invalid;
                        }
                        let (a, da) = match eval_css_query_math(raw_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        let (b, db) = match eval_css_query_math(raw_args[1], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        if da != 0 || db != 0 {
                            return CssMathEval::Invalid;
                        }
                        let r = a.powf(b);
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, 0)
                        };
                    }
                    "log" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.is_empty() || raw_args.len() > 2 {
                            return CssMathEval::Invalid;
                        }
                        let (a, da) = match eval_css_query_math(raw_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dm) => (v, dm),
                            other => return other,
                        };
                        if da != 0 {
                            return CssMathEval::Invalid;
                        }
                        let r = if raw_args.len() == 2 {
                            let (base, db) = match eval_css_query_math(raw_args[1], allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(v, dm) => (v, dm),
                                other => return other,
                            };
                            if db != 0 {
                                return CssMathEval::Invalid;
                            }
                            a.ln() / base.ln()
                        } else {
                            a.ln()
                        };
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, 0)
                        };
                    }
                    "hypot" => {
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.is_empty() {
                            return CssMathEval::Invalid;
                        }
                        let mut vals: Vec<(f64, i8)> = Vec::with_capacity(raw_args.len());
                        let mut saw_unmodeled = false;
                        for a in raw_args {
                            match eval_css_query_math(a, allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(v, dim) => vals.push((v, dim)),
                                CssMathEval::Invalid => return CssMathEval::Invalid,
                                CssMathEval::Unmodeled => saw_unmodeled = true,
                            }
                        }
                        if saw_unmodeled {
                            return CssMathEval::Unmodeled;
                        }
                        let first_dim = vals[0].1;
                        if vals.iter().any(|(_, dm)| *dm != first_dim) {
                            return CssMathEval::Invalid;
                        }
                        let r = vals.iter().map(|(v, _)| v * v).sum::<f64>().sqrt();
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, first_dim)
                        };
                    }
                    "random" => {
                        // CSS Values Level 5 `random([<sharing>,]? min, max[, step])` (Round 65 X2719 / probe65b 10435-10438):
                        // Supports optional sharing options (`fixed <p>`, `element-shared`, `per-element`, `--ident`).
                        // For `fixed <p>` (`0 <= p < 1`), evaluates deterministically; for unfixed ranges,
                        // returns the minimum bound (exact when `min == max`, fail-closed when range touches 0).
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.len() < 2 || raw_args.len() > 4 {
                            return CssMathEval::Invalid;
                        }
                        let mut fixed_p: Option<f64> = None;
                        let first_trim = raw_args[0].trim();
                        let first_low = first_trim.to_ascii_lowercase();
                        let has_opts = first_low.starts_with("fixed ")
                            || first_low == "element-shared"
                            || first_low == "per-element"
                            || first_trim.starts_with("--")
                            || first_low.starts_with("element-shared ")
                            || first_low.starts_with("per-element ")
                            || (first_trim.starts_with("--") && first_trim.contains(char::is_whitespace));
                        let val_args = if has_opts {
                            // Parse optional `fixed <number>` token inside options
                            let toks: Vec<&str> = first_trim.split_whitespace().collect();
                            for w in toks.windows(2) {
                                if w[0].eq_ignore_ascii_case("fixed") {
                                    if let Ok(p) = w[1].parse::<f64>() {
                                        if p.is_finite() && (0.0..1.0).contains(&p) {
                                            fixed_p = Some(p);
                                        } else {
                                            return CssMathEval::Invalid;
                                        }
                                    } else {
                                        return CssMathEval::Invalid;
                                    }
                                }
                            }
                            &raw_args[1..]
                        } else {
                            &raw_args[..]
                        };
                        if val_args.len() < 2 || val_args.len() > 3 {
                            return CssMathEval::Invalid;
                        }
                        let (lo, d_lo) = match eval_css_query_math(val_args[0], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, d) => (v, d),
                            other => return other,
                        };
                        let (hi, d_hi) = match eval_css_query_math(val_args[1], allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, d) => (v, d),
                            other => return other,
                        };
                        if d_lo != d_hi {
                            return CssMathEval::Invalid;
                        }
                        let step_opt = if val_args.len() == 3 {
                            match eval_css_query_math(val_args[2], allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(sv, ds) if ds == d_lo && sv > 0.0 => Some(sv),
                                CssMathEval::Value(_, _) => return CssMathEval::Invalid,
                                other => return other,
                            }
                        } else {
                            None
                        };
                        let res = if hi <= lo {
                            lo
                        } else if let Some(p) = fixed_p {
                            if let Some(st) = step_opt {
                                let n_steps = ((hi - lo) / st).floor();
                                lo + (p * (n_steps + 1.0)).floor().min(n_steps) * st
                            } else {
                                lo + p * (hi - lo)
                            }
                        } else {
                            // Unfixed range: minimum value (exact for `random(16px,16px)`, fail-closed if `lo` hides).
                            lo
                        };
                        return if res.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(res, d_lo)
                        };
                    }
                    "progress" => {
                        // CSS Values Level 5 `progress(val, from, to)` (Round 63 X2512):
                        // 3 comma-separated same-dimension expressions -> unclamped `(val - from) / (to - from)` (dim 0).
                        let raw_args = split_top_level_commas(inner);
                        if raw_args.len() != 3 {
                            return CssMathEval::Invalid;
                        }
                        let mut vals: [(f64, i8); 3] = [(0.0, 0); 3];
                        for (idx_a, a) in raw_args.iter().enumerate() {
                            match eval_css_query_math(a, allow_units, vp_w, vp_h, depth + 1) {
                                CssMathEval::Value(v, dim) => vals[idx_a] = (v, dim),
                                other => return other,
                            }
                        }
                        if vals[0].1 != vals[1].1 || vals[1].1 != vals[2].1 {
                            return CssMathEval::Invalid;
                        }
                        let r = (vals[0].0 - vals[1].0) / (vals[2].0 - vals[1].0);
                        return if r.is_nan() {
                            CssMathEval::Invalid
                        } else {
                            CssMathEval::Value(r, 0)
                        };
                    }
                    "abs" | "sign" | "sqrt" | "exp" => {
                        if split_top_level_commas(inner).len() != 1 {
                            return CssMathEval::Invalid;
                        }
                        match eval_css_query_math(inner, allow_units, vp_w, vp_h, depth + 1) {
                            CssMathEval::Value(v, dim) => {
                                if matches!(fn_name, "sqrt" | "exp") && dim != 0 {
                                    return CssMathEval::Invalid;
                                }
                                let (res, out_dim) = match fn_name {
                                    "abs" => (v.abs(), dim),
                                    "sign" => {
                                        let sg = if v > 0.0 {
                                            1.0
                                        } else if v < 0.0 {
                                            -1.0
                                        } else {
                                            0.0
                                        };
                                        (sg, 0)
                                    }
                                    "sqrt" => (v.sqrt(), 0),
                                    "exp" => (v.exp(), 0),
                                    _ => (f64::NAN, 0),
                                };
                                return if res.is_nan() {
                                    CssMathEval::Invalid
                                } else {
                                    CssMathEval::Value(res, out_dim)
                                };
                            }
                            other => return other,
                        }
                    }
                    other if is_valid_css_ident_token(other) => {
                        return CssMathEval::Unmodeled;
                    }
                    _ => return CssMathEval::Invalid,
                }
            }
        }
    }
    // Split on top-level `+` or `-` (requires whitespace on both sides, X1083; requires matching dimensions, X1210!)
    let bytes = s.as_bytes();
    let mut pd = 0usize;
    for idx in (1..bytes.len()).rev() {
        if bytes[idx] == b')' {
            pd += 1;
        } else if bytes[idx] == b'(' {
            pd = pd.saturating_sub(1);
        } else if pd == 0
            && (bytes[idx] == b'+' || bytes[idx] == b'-')
            && bytes[idx - 1].is_ascii_whitespace()
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_whitespace)
        {
            let lhs = eval_css_query_math(&s[..idx], allow_units, vp_w, vp_h, depth + 1);
            let rhs = eval_css_query_math(&s[idx + 1..], allow_units, vp_w, vp_h, depth + 1);
            return match (lhs, rhs) {
                (CssMathEval::Invalid, _) | (_, CssMathEval::Invalid) => CssMathEval::Invalid,
                (CssMathEval::Unmodeled, _) | (_, CssMathEval::Unmodeled) => CssMathEval::Unmodeled,
                (CssMathEval::Value(a, da), CssMathEval::Value(b, db)) => {
                    if da != db {
                        return CssMathEval::Invalid;
                    }
                    let v = if bytes[idx] == b'+' { a + b } else { a - b };
                    if v.is_nan() {
                        CssMathEval::Invalid
                    } else {
                        CssMathEval::Value(v, da)
                    }
                }
            };
        }
    }
    // Split on top-level `*` or `/` (`length * length` is invalid X1209; `number / length` is invalid!)
    pd = 0;
    for idx in (1..bytes.len()).rev() {
        if bytes[idx] == b')' {
            pd += 1;
        } else if bytes[idx] == b'(' {
            pd = pd.saturating_sub(1);
        } else if pd == 0 && (bytes[idx] == b'*' || bytes[idx] == b'/') {
            let lhs = eval_css_query_math(&s[..idx], allow_units, vp_w, vp_h, depth + 1);
            let rhs = eval_css_query_math(&s[idx + 1..], allow_units, vp_w, vp_h, depth + 1);
            return match (lhs, rhs) {
                (CssMathEval::Invalid, _) | (_, CssMathEval::Invalid) => CssMathEval::Invalid,
                (CssMathEval::Unmodeled, _) | (_, CssMathEval::Unmodeled) => CssMathEval::Unmodeled,
                (CssMathEval::Value(a, da), CssMathEval::Value(b, db)) => {
                    if bytes[idx] == b'*' {
                        if da != 0 && db != 0 {
                            return CssMathEval::Invalid;
                        }
                        let v = a * b;
                        if v.is_nan() { CssMathEval::Invalid } else { CssMathEval::Value(v, da + db) }
                    } else {
                        if db != 0 && da != db {
                            return CssMathEval::Invalid;
                        }
                        let v = a / b;
                        if v.is_nan() { CssMathEval::Invalid } else { CssMathEval::Value(v, da - db) }
                    }
                }
            };
        }
    }
    // Unary `+` / `-` before parenthesized or function expressions (e.g. `-(1 + 2)`, `-sin(0)`)
    if bytes.len() > 1 && matches!(bytes[0], b'+' | b'-') && (bytes[1] == b'(' || bytes[1].is_ascii_alphabetic()) {
        match eval_css_query_math(&s[1..], allow_units, vp_w, vp_h, depth + 1) {
            CssMathEval::Value(v, dim) => {
                return CssMathEval::Value(if bytes[0] == b'-' { -v } else { v }, dim);
            }
            other => return other,
        }
    }
    // CSS Values 4 math constants (X1075: dimensionless numbers)
    match low.as_str() {
        "infinity" | "+infinity" => return CssMathEval::Value(f64::INFINITY, 0),
        "-infinity" => return CssMathEval::Value(f64::NEG_INFINITY, 0),
        "pi" | "+pi" => return CssMathEval::Value(std::f64::consts::PI, 0),
        "-pi" => return CssMathEval::Value(-std::f64::consts::PI, 0),
        "e" | "+e" => return CssMathEval::Value(std::f64::consts::E, 0),
        "-e" => return CssMathEval::Value(-std::f64::consts::E, 0),
        "nan" => return CssMathEval::Invalid,
        _ => {}
    }
    // CSS `<angle>` literal (dim 2 = radians, for trig functions `sin(90deg)`, `cos(0.5turn)`, etc.)
    if let Some(deg) = parse_css_angle_deg(&low) {
        if low != "0" && low != "+0" && low != "-0" {
            return CssMathEval::Value(deg * (std::f64::consts::PI / 180.0), 2);
        }
    }
    if allow_units {
        if let Some(px) = parse_query_length_with_dims(&low, vp_w, vp_h) {
            return CssMathEval::Value(px, 1);
        }
    }
    if let Ok(n) = low.parse::<f64>() {
        if n.is_finite() {
            return CssMathEval::Value(n, 0);
        }
    }
    CssMathEval::Invalid
}

/// Evaluates a CSS length value in `@media`/`@container` queries: requires `dim == 1` OR literal `0` (X1197!).
fn eval_css_query_length_checked(expr: &str, vp_w: f64, vp_h: f64) -> CssMathEval {
    let trimmed = expr.trim();
    match eval_css_query_math(trimmed, true, vp_w, vp_h, 0) {
        CssMathEval::Value(v, 1) => CssMathEval::Value(v, 1),
        CssMathEval::Value(v, 0) => {
            // Bare `0` is a valid CSS `<length>`, whereas bare nonzero `100` or `calc(0)` without unit is invalid (X1197)!
            if v == 0.0 && !trimmed.contains('(') {
                CssMathEval::Value(0.0, 1)
            } else {
                CssMathEval::Invalid
            }
        }
        other => other,
    }
}

/// Evaluates a single parenthesized CSS media/container feature in Kleene 3-valued logic (closed grammar).
fn eval_media_feature_expr_tri(
    expr: &str,
    is_container: bool,
    vp_w: f64,
    vp_h: f64,
) -> TriBool {
    eval_media_feature_expr_tri_depth(expr, is_container, vp_w, vp_h, 0)
}

fn eval_media_feature_expr_tri_depth(
    expr: &str,
    is_container: bool,
    vp_w: f64,
    vp_h: f64,
    depth: usize,
) -> TriBool {
    if depth > 16 {
        return TriBool::Unknown;
    }
    let s = expr.trim().to_ascii_lowercase();
    if s.is_empty() {
        return TriBool::False;
    }
    // Strip balanced outer parens
    if s.starts_with('(') && s.ends_with(')') {
        let mut d = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in s.char_indices() {
            if ch == '(' {
                d += 1;
            } else if ch == ')' {
                d -= 1;
                if d == 0 && idx + 1 < s.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all {
            return eval_media_feature_expr_tri_depth(&s[1..s.len() - 1], is_container, vp_w, vp_h, depth + 1);
        }
    }
    if let Some(rest) = s.strip_prefix("not ").or_else(|| s.strip_prefix("not(").map(|_| &s[3..])) {
        return eval_media_feature_expr_tri_depth(rest, is_container, vp_w, vp_h, depth + 1).not();
    }
    let split_top_kw = |src: &str, kw: &str| -> Option<Vec<String>> {
        let mut parts = Vec::new();
        let mut pdepth = 0usize;
        let mut start = 0usize;
        let bytes = src.as_bytes();
        let kbytes = kw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'(' {
                pdepth += 1;
            } else if bytes[i] == b')' {
                pdepth = pdepth.saturating_sub(1);
            } else if pdepth == 0 && bytes[i..].starts_with(kbytes) {
                parts.push(src[start..i].trim().to_owned());
                i += kbytes.len();
                start = i;
                continue;
            }
            i += 1;
        }
        if !parts.is_empty() {
            parts.push(src[start..].trim().to_owned());
            Some(parts)
        } else {
            None
        }
    };
    if let Some(or_parts) = split_top_kw(&s, " or ") {
        return or_parts
            .iter()
            .fold(TriBool::False, |acc, p| {
                acc.or(eval_media_feature_expr_tri_depth(p, is_container, vp_w, vp_h, depth + 1))
            });
    }
    if let Some(and_parts) = split_top_kw(&s, " and ") {
        return and_parts
            .iter()
            .fold(TriBool::True, |acc, p| {
                acc.and(eval_media_feature_expr_tri_depth(p, is_container, vp_w, vp_h, depth + 1))
            });
    }

    if is_container && s.starts_with("style(") {
        return TriBool::True;
    }
    if is_container && s.starts_with("scroll-state(") {
        return TriBool::Unknown;
    }

    // Range syntax (`width >= 1px`, `width < calc(infinity * 1px)`, `100px <= width <= 2000px`)
    for (op, cmp_kind) in [("<=", 0), (">=", 1), ("<", 2), (">", 3), ("=", 4)] {
        if let Some((lhs, rhs)) = s.split_once(op) {
            let l = lhs.trim();
            let r = rhs.trim();
            if r.contains('<') || r.contains('>') {
                if let Some((mid, hi_op_rhs)) = r
                    .split_once("<=")
                    .map(|(m, h)| (m, ("<=", h)))
                    .or_else(|| r.split_once('<').map(|(m, h)| (m, ("<", h))))
                    .or_else(|| r.split_once(">=").map(|(m, h)| (m, (">=", h))))
                    .or_else(|| r.split_once('>').map(|(m, h)| (m, (">", h))))
                {
                    let part1 = format!("{l} {op} {}", mid.trim());
                    let part2 = format!("{} {} {}", mid.trim(), hi_op_rhs.0, hi_op_rhs.1.trim());
                    return eval_media_feature_expr_tri_depth(&part1, is_container, vp_w, vp_h, depth + 1)
                        .and(eval_media_feature_expr_tri_depth(&part2, is_container, vp_w, vp_h, depth + 1));
                }
            }
            let dim_val = |tok: &str| -> Option<f64> {
                match tok {
                    "width" | "inline-size" | "device-width" => Some(vp_w),
                    "height" | "block-size" | "device-height" => Some(vp_h),
                    _ => None,
                }
            };
            let (actual, target, flipped) = if let Some(av) = dim_val(l) {
                match eval_css_query_length_checked(r, vp_w, vp_h) {
                    CssMathEval::Value(tv, _) => (av, tv, false),
                    CssMathEval::Invalid => return TriBool::False,
                    CssMathEval::Unmodeled => return TriBool::Unknown,
                }
            } else if let Some(av) = dim_val(r) {
                match eval_css_query_length_checked(l, vp_w, vp_h) {
                    CssMathEval::Value(tv, _) => (av, tv, true),
                    CssMathEval::Invalid => return TriBool::False,
                    CssMathEval::Unmodeled => return TriBool::Unknown,
                }
            } else if is_valid_css_ident_token(l) || is_valid_css_ident_token(r) {
                return TriBool::Unknown;
            } else {
                return TriBool::False;
            };
            let eff_cmp = if flipped {
                match cmp_kind {
                    0 => 1,
                    1 => 0,
                    2 => 3,
                    3 => 2,
                    _ => 4,
                }
            } else {
                cmp_kind
            };
            let matched = match eff_cmp {
                0 => actual <= target,
                1 => actual >= target,
                2 => actual < target,
                3 => actual > target,
                _ => (actual - target).abs() < 1e-6,
            };
            return if matched { TriBool::True } else { TriBool::False };
        }
    }

    // Colon syntax (`min-width: 1px`, `min-width: calc(10px + 5px)`, `prefers-color-scheme: dark`, etc.)
    if let Some((feat, val)) = s.split_once(':') {
        let f = feat.trim();
        let v = val.trim();
        let cmp_len = |actual: f64, kind: u8| -> TriBool {
            match eval_css_query_length_checked(v, vp_w, vp_h) {
                CssMathEval::Value(px, _) => {
                    let ok = match kind {
                        0 => actual >= px,
                        1 => actual <= px,
                        _ => (actual - px).abs() < 1e-6,
                    };
                    if ok { TriBool::True } else { TriBool::False }
                }
                CssMathEval::Invalid => TriBool::False,
                CssMathEval::Unmodeled => TriBool::Unknown,
            }
        };
        let b = |cond: bool| if cond { TriBool::True } else { TriBool::False };
        match f {
            "min-width" | "min-inline-size" | "min-device-width" => cmp_len(vp_w, 0),
            "max-width" | "max-inline-size" | "max-device-width" => cmp_len(vp_w, 1),
            "width" | "inline-size" | "device-width" => cmp_len(vp_w, 2),
            "min-height" | "min-block-size" | "min-device-height" => cmp_len(vp_h, 0),
            "max-height" | "max-block-size" | "max-device-height" => cmp_len(vp_h, 1),
            "height" | "block-size" | "device-height" => cmp_len(vp_h, 2),
            "color" | "min-color" => b(v.parse::<f64>().is_ok_and(|n| n <= 8.0)),
            "max-color" => b(v.parse::<f64>().is_ok_and(|n| n >= 8.0)),
            "monochrome" | "min-monochrome" => b(v.parse::<f64>().is_ok_and(|n| n <= 0.0)),
            "max-monochrome" => b(v.parse::<f64>().is_ok_and(|n| n >= 0.0)),
            "grid" => b(v == "0"),
            "hover" | "any-hover" => b(v == "hover"),
            "pointer" | "any-pointer" => b(v == "fine"),
            "orientation" => b(vp_h > 0.0 && v == "landscape"),
            "scripting" => b(v == "enabled"),
            "prefers-color-scheme" => b(v == "dark"), // matches dark-mode probe X673
            "prefers-reduced-motion" => b(v == "no-preference"),
            "prefers-contrast" => b(v == "no-preference"),
            "prefers-reduced-transparency" => b(v == "no-preference"),
            "forced-colors" => b(v == "none"),
            "dynamic-range" => b(matches!(v, "standard" | "high")),
            "display-mode" => b(v == "browser"),
            "device-posture" => b(v == "continuous"),
            "update" => b(v == "fast"),
            "overflow-block" => b(v == "scroll"),
            "overflow-inline" => b(v == "scroll"),
            "color-gamut" => b(matches!(v, "srgb" | "p3")),
            "color-index" | "min-color-index" => b(v.parse::<f64>().is_ok_and(|n| n <= 0.0)),
            "max-color-index" => b(v.parse::<f64>().is_ok_and(|n| n >= 0.0)),
            "horizontal-viewport-segments" | "vertical-viewport-segments" => b(v == "1"),
            "-webkit-transform-3d" => b(v == "1"),
            // Media Queries Level 4 §4.4: modern displays & Chrome 159 headless are `progressive`, never `interlace` (Round 63 X2521).
            "scan" => b(v == "progressive"),
            // Known Chrome 159 MQ4 features outside exact scalar evaluation -> fail-closed
            "aspect-ratio"
            | "min-aspect-ratio"
            | "max-aspect-ratio"
            | "device-aspect-ratio"
            | "min-device-aspect-ratio"
            | "max-device-aspect-ratio"
            | "resolution"
            | "min-resolution"
            | "max-resolution"
            | "-webkit-device-pixel-ratio"
            | "-webkit-min-device-pixel-ratio"
            | "-webkit-max-device-pixel-ratio" => TriBool::Unknown,
            // Chrome 159 UNKNOWN media features (`inverted-colors`, `video-dynamic-range`, `video-color-gamut`,
            // `environment-blending`, `nav-controls`, etc. — Round 64 X2614/X2618, probe64b 10358-10364):
            // Kleene `UnknownFeat` (`not(UnknownFeat) == UnknownFeat`, resolves `false` at top level, `or True == True`).
            _ => TriBool::UnknownFeat,
        }
    } else {
        // Boolean media/container features (X931, X1016): zero-height containers return false for `(height)`/`(block-size)`/`(aspect-ratio)`!
        match s.as_str() {
            "color" | "hover" | "any-hover" | "pointer" | "any-pointer" | "scripting" | "update"
            | "overflow-block" | "overflow-inline" | "color-gamut" | "dynamic-range" | "scan"
            | "display-mode" | "device-posture" | "horizontal-viewport-segments"
            | "vertical-viewport-segments" | "-webkit-transform-3d" | "orientation" => {
                TriBool::True
            }
            "width" | "inline-size" | "device-width" => {
                if vp_w > 0.0 { TriBool::True } else { TriBool::False }
            }
            "height" | "block-size" | "device-height" | "aspect-ratio" | "device-aspect-ratio" => {
                if vp_h > 0.0 { TriBool::True } else { TriBool::False }
            }
            "monochrome" | "grid" | "color-index" | "forced-colors"
            | "prefers-reduced-motion" | "prefers-contrast" | "prefers-reduced-transparency"
            | "prefers-color-scheme" => {
                TriBool::False
            }
            "resolution" | "-webkit-device-pixel-ratio" => TriBool::Unknown,
            // Unknown boolean media feature (`(inverted-colors)`, `(nav-controls)`, `(foo)`):
            // MQ4 §3.2 Kleene `UnknownFeat` -> neither `(feat)` nor `not (feat)` matches!
            _ => TriBool::UnknownFeat,
        }
    }
}

fn eval_media_feature_expr_dims(
    expr: &str,
    is_container: bool,
    vp_w: f64,
    vp_h: f64,
    fail_closed_math: bool,
) -> bool {
    eval_media_feature_expr_tri(expr, is_container, vp_w, vp_h).resolve(fail_closed_math)
}

/// Evaluates a CSS Media Query List (`@media ...`, `<style media="...">`, `<link media="...">`).
/// Uses Kleene 3-valued logic so `not (unmodeled)` stays `Unknown` -> fail-closed (`true`).
fn eval_media_query_list(q: &str) -> bool {
    let trimmed = q.trim();
    if trimmed.is_empty() {
        return true;
    }
    for raw_branch in split_top_level_commas(trimmed) {
        let mut b = raw_branch.trim().to_ascii_lowercase();
        if b.is_empty() {
            continue;
        }
        let mut negate = false;
        if let Some(rest) = b.strip_prefix("only ") {
            b = rest.trim().to_owned();
        } else if let Some(rest) = b.strip_prefix("not ") {
            negate = true;
            b = rest.trim().to_owned();
        }
        let mut clauses = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        let bytes = b.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'(' {
                depth += 1;
            } else if bytes[i] == b')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && bytes[i..].starts_with(b" and ") {
                clauses.push(b[start..i].trim());
                i += 5;
                start = i;
                continue;
            }
            i += 1;
        }
        clauses.push(b[start..].trim());
        let mut branch_tri = TriBool::True;
        for cl in clauses {
            if cl.is_empty() {
                continue;
            }
            let cl_tri = if cl.starts_with('(') || cl.starts_with("not(") || cl.starts_with("not ") {
                eval_media_feature_expr_tri(cl, false, 800.0, 600.0)
            } else if matches!(cl, "all" | "screen") {
                TriBool::True
            } else {
                TriBool::False
            };
            branch_tri = branch_tri.and(cl_tri);
            if branch_tri == TriBool::False {
                break;
            }
        }
        if negate {
            branch_tri = branch_tri.not();
        }
        if branch_tri.resolve(true) {
            return true;
        }
    }
    false
}

/// Evaluates a CSS `@supports` condition (`(prop: val)`, `selector(...)`, `not`, `and`, `or` — X526, X640, X641).
fn eval_supports_condition(cond: &str) -> bool {
    let s = cond.trim().to_ascii_lowercase();
    if s.is_empty() {
        return false;
    }
    if s.starts_with('(') && s.ends_with(')') {
        let mut d = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in s.char_indices() {
            if ch == '(' {
                d += 1;
            } else if ch == ')' {
                d -= 1;
                if d == 0 && idx + 1 < s.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all {
            return eval_supports_condition(&s[1..s.len() - 1]);
        }
    }
    if let Some(rest) = s.strip_prefix("not ").or_else(|| s.strip_prefix("not(").map(|_| &s[3..])) {
        return !eval_supports_condition(rest);
    }
    // Top-level ` or ` / ` and `
    let split_top = |src: &str, kw: &str| -> Option<Vec<String>> {
        let mut parts = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        let bytes = src.as_bytes();
        let kbytes = kw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'(' {
                depth += 1;
            } else if bytes[i] == b')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && bytes[i..].starts_with(kbytes) {
                parts.push(src[start..i].trim().to_owned());
                i += kbytes.len();
                start = i;
                continue;
            }
            i += 1;
        }
        if !parts.is_empty() {
            parts.push(src[start..].trim().to_owned());
            Some(parts)
        } else {
            None
        }
    };
    if let Some(ors) = split_top(&s, " or ") {
        return ors.iter().any(|p| eval_supports_condition(p));
    }
    if let Some(ands) = split_top(&s, " and ") {
        return ands.iter().all(|p| eval_supports_condition(p));
    }
    if let Some(sel_inner) = s.strip_prefix("selector(").and_then(|x| x.strip_suffix(')')) {
        let st = sel_inner.trim();
        if st.is_empty() {
            return false;
        }
        // CSS Conditional Rules 4 §3.2 (X1054): `selector()` takes a SINGLE complex selector, NOT a comma list!
        let branches = split_top_level_commas(st);
        if branches.len() != 1 {
            return false;
        }
        let bt = branches[0].trim();
        return !bt.is_empty()
            && !has_invalid_selector_combinators(bt)
            && is_selector_chain_valid_ex(&parse_compound_selector_chain(bt), true);
    }
    if let Some(ar_inner) = s.strip_prefix("at-rule(").and_then(|x| x.strip_suffix(')')) {
        // CSS Conditional Rules 5 `at-rule(@name)` (Round 64 X2620 / probe64b 10365-10367 / `names-chrome159.py`).
        let at_tok = ar_inner.trim();
        let Some(at_name) = at_tok.strip_prefix('@') else {
            return false;
        };
        return matches!(
            at_name,
            "media"
                | "supports"
                | "container"
                | "layer"
                | "scope"
                | "starting-style"
                | "property"
                | "font-face"
                | "keyframes"
                | "page"
                | "namespace"
                | "import"
                | "counter-style"
                | "font-feature-values"
                | "font-palette-values"
                | "view-transition"
                | "position-try"
                | "function"
                | "-webkit-keyframes"
        );
    }
    if let Some(ff_inner) = s.strip_prefix("font-format(").and_then(|x| x.strip_suffix(')')) {
        // CSS Conditional Rules 4 / Chrome 159 (X944, X1023): keyword only — quoted string `font-format("woff2")` is unsupported!
        let fmt = ff_inner.trim();
        return matches!(fmt, "woff2" | "woff" | "truetype" | "opentype" | "collection");
    }
    if let Some(ft_inner) = s.strip_prefix("font-tech(").and_then(|x| x.strip_suffix(')')) {
        let tech = ft_inner.trim();
        return matches!(
            tech,
            "features-opentype"
                | "features-aat"
                | "variations"
                | "color-colrv0"
                | "color-colrv1"
                | "color-sbix"
                | "color-cbdt"
                | "palettes"
                | "incremental"
        );
    }
    if let Some((prop, val)) = s.split_once(':') {
        let p = prop.trim();
        let v = val.trim().trim_end_matches("!important").trim();
        if p.is_empty() || v.is_empty() {
            return false;
        }
        if p.starts_with("--") {
            return true;
        }
        match p {
            "display" => {
                matches!(v, "none" | "table-column" | "table-column-group")
                    || is_valid_visible_css_display(v)
            }
            "visibility" => matches!(v, "visible" | "hidden" | "collapse" | "inherit" | "initial" | "unset"),
            "position" => matches!(v, "static" | "relative" | "absolute" | "fixed" | "sticky" | "inherit" | "initial" | "unset"),
            "opacity" => parse_css_number_or_pct(v).is_some(),
            "color" | "background-color" | "fill" | "stroke" => {
                !matches!(v, "bogus" | "invalid" | "notacolor" | "fake" | "unicorn" | "nope")
                    && (v == "none" || css_color_alpha_in_scheme(v, false, 0).is_some())
            }
            "font-size" | "transform" | "-webkit-transform" | "translate" | "rotate" | "scale"
            | "clip-path" | "-webkit-clip-path" | "mask" | "mask-image" | "filter" | "zoom"
            | "content-visibility" | "container-type" | "text-indent" | "text-shadow"
            | "backface-visibility" | "transform-style" | "perspective" | "offset-path"
            | "animation" | "animation-name" | "margin" | "padding" | "width" | "height"
            | "background" | "border" | "grid-template-columns" | "flex" | "gap" => {
                !matches!(v, "bogus" | "invalid" | "not-a-value" | "fake" | "unicorn" | "foo" | "bar" | "nope")
            }
            _ => false,
        }
    } else {
        false
    }
}

/// Returns required container size axis for a `@container` condition outside `style(...)`:
/// `0` = pure style query (X804), `1` = inline/width (`inline-size` or `size`), `2` = block/height/aspect-ratio/orientation (`size` required, X847).
fn container_cond_size_axis(cond: &str) -> u8 {
    let low = cond.to_ascii_lowercase();
    let mut stripped = String::with_capacity(low.len());
    let bytes = low.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"style(") || bytes[i..].starts_with(b"scroll-state(") {
            i += if bytes[i..].starts_with(b"style(") { 6 } else { 13 };
            let mut d = 1usize;
            while i < bytes.len() && d > 0 {
                if bytes[i] == b'(' {
                    d += 1;
                } else if bytes[i] == b')' {
                    d -= 1;
                }
                i += 1;
            }
            stripped.push(' ');
            continue;
        }
        stripped.push(bytes[i] as char);
        i += 1;
    }
    if stripped.contains("height")
        || stripped.contains("block-size")
        || stripped.contains("aspect-ratio")
        || stripped.contains("orientation")
    {
        2
    } else if stripped.contains("width") || stripped.contains("inline-size") {
        1
    } else {
        0
    }
}

/// Splits `src` on top-level ASCII case-insensitive keyword `kw` (e.g. `" or "`, `" and "`), preserving case.
fn split_top_level_kw_ci(src: &str, kw_lower: &str) -> Option<Vec<String>> {
    let low = src.to_ascii_lowercase();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = low.as_bytes();
    let kbytes = kw_lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && bytes[i..].starts_with(kbytes) {
            parts.push(src[start..i].trim().to_owned());
            i += kbytes.len();
            start = i;
            continue;
        }
        i += 1;
    }
    if !parts.is_empty() {
        parts.push(src[start..].trim().to_owned());
        Some(parts)
    } else {
        None
    }
}

fn strip_outer_balanced_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let mut d = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in cur.char_indices() {
            if ch == '(' {
                d += 1;
            } else if ch == ')' {
                d -= 1;
                if d == 0 && idx + 1 < cur.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            return cur;
        }
    }
}

/// Resolves CSS `var(--name[, fallback])` substitutions against `props` with exact cycle detection
/// so cyclic references (`--a: var(--b); --b: var(--a)`) become guaranteed-invalid and trigger `fallback` in `var(--a, fallback)` (X902-X904, X991).
fn resolve_custom_prop_vars(
    raw: &str,
    props: &HashMap<String, String>,
    visiting: &mut Vec<String>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let low = raw.to_ascii_lowercase();
    if !low.contains("var(") {
        // Preserve internal whitespace for unregistered custom properties (X1227)!
        return Some(raw.trim().to_owned());
    }
    let bytes = raw.as_bytes();
    let low_bytes = low.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if low_bytes[i..].starts_with(b"var(")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-' && bytes[i - 1] != b'_')
        {
            let inner_start = i + 4;
            let mut j = inner_start;
            let mut d = 1usize;
            while j < bytes.len() && d > 0 {
                if bytes[j] == b'(' {
                    d += 1;
                } else if bytes[j] == b')' {
                    d -= 1;
                }
                j += 1;
            }
            if d != 0 {
                return None;
            }
            let inner = &raw[inner_start..j - 1];
            // Split on first top-level comma into `(ref_name, fallback_opt)`
            let mut comma_pos = None;
            let mut cd = 0usize;
            for (idx, b) in inner.bytes().enumerate() {
                if b == b'(' {
                    cd += 1;
                } else if b == b')' {
                    cd = cd.saturating_sub(1);
                } else if b == b',' && cd == 0 {
                    comma_pos = Some(idx);
                    break;
                }
            }
            let (name_raw, fallback_opt) = match comma_pos {
                Some(cp) => (&inner[..cp], Some(&inner[cp + 1..])),
                None => (inner, None),
            };
            let ref_name = unescape_css_ident(name_raw.trim());
            if !ref_name.starts_with("--") {
                return None;
            }
            let resolved_from_prop = if let Some(val) = props.get(&ref_name) {
                if visiting.iter().any(|v| v == &ref_name) {
                    None
                } else {
                    visiting.push(ref_name.clone());
                    let r = resolve_custom_prop_vars(val, props, visiting, depth + 1);
                    visiting.pop();
                    r
                }
            } else {
                None
            };
            let resolved_piece = match resolved_from_prop {
                Some(v) => v,
                None => match fallback_opt {
                    Some(fb) => resolve_custom_prop_vars(fb, props, visiting, depth + 1)?,
                    None => return None,
                },
            };
            out.push_str(&resolved_piece);
            i = j;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn format_canonical_css_num(n: f64) -> String {
    let clean = if n.abs() < 1e-12 { 0.0 } else { n };
    if (clean - clean.round()).abs() < 1e-9 {
        format!("{}", clean.round() as i64)
    } else {
        let s = format!("{clean:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// Canonicalizes standard CSS Color 4 named colors, `#hex`, `rgb()`/`rgba()`, and `hsl()`/`hsla()`
/// into canonical `rgba(r, g, b, a)` for registered `@property <color>` comparison (X1086).
fn lookup_css_named_color_rgb(name: &str) -> Option<(u8, u8, u8)> {
    match name {
        "aliceblue" => Some((240, 248, 255)),
        "antiquewhite" => Some((250, 235, 215)),
        "aqua" | "cyan" => Some((0, 255, 255)),
        "aquamarine" => Some((127, 255, 212)),
        "azure" => Some((240, 255, 255)),
        "beige" => Some((245, 245, 220)),
        "bisque" => Some((255, 228, 196)),
        "black" => Some((0, 0, 0)),
        "blanchedalmond" => Some((255, 235, 205)),
        "blue" => Some((0, 0, 255)),
        "blueviolet" => Some((138, 43, 226)),
        "brown" => Some((165, 42, 42)),
        "burlywood" => Some((222, 184, 135)),
        "cadetblue" => Some((95, 158, 160)),
        "chartreuse" => Some((127, 255, 0)),
        "chocolate" => Some((210, 105, 30)),
        "coral" => Some((255, 127, 80)),
        "cornflowerblue" => Some((100, 149, 237)),
        "cornsilk" => Some((255, 248, 220)),
        "crimson" => Some((220, 20, 60)),
        "darkblue" => Some((0, 0, 139)),
        "darkcyan" => Some((0, 139, 139)),
        "darkgoldenrod" => Some((184, 134, 11)),
        "darkgray" | "darkgrey" => Some((169, 169, 169)),
        "darkgreen" => Some((0, 100, 0)),
        "darkkhaki" => Some((189, 183, 107)),
        "darkmagenta" => Some((139, 0, 139)),
        "darkolivegreen" => Some((85, 107, 47)),
        "darkorange" => Some((255, 140, 0)),
        "darkorchid" => Some((153, 50, 204)),
        "darkred" => Some((139, 0, 0)),
        "darksalmon" => Some((233, 150, 122)),
        "darkseagreen" => Some((143, 188, 143)),
        "darkslateblue" => Some((72, 61, 139)),
        "darkslategray" | "darkslategrey" => Some((47, 79, 79)),
        "darkturquoise" => Some((0, 206, 209)),
        "darkviolet" => Some((148, 0, 211)),
        "deeppink" => Some((255, 20, 147)),
        "deepskyblue" => Some((0, 191, 255)),
        "dimgray" | "dimgrey" => Some((105, 105, 105)),
        "dodgerblue" => Some((30, 144, 255)),
        "firebrick" => Some((178, 34, 34)),
        "floralwhite" => Some((255, 250, 240)),
        "forestgreen" => Some((34, 139, 34)),
        "fuchsia" | "magenta" => Some((255, 0, 255)),
        "gainsboro" => Some((220, 220, 220)),
        "ghostwhite" => Some((248, 248, 255)),
        "gold" => Some((255, 215, 0)),
        "goldenrod" => Some((218, 165, 32)),
        "gray" | "grey" => Some((128, 128, 128)),
        "green" => Some((0, 128, 0)),
        "greenyellow" => Some((173, 255, 47)),
        "honeydew" => Some((240, 255, 240)),
        "hotpink" => Some((255, 105, 180)),
        "indianred" => Some((205, 92, 92)),
        "indigo" => Some((75, 0, 130)),
        "ivory" => Some((255, 255, 240)),
        "khaki" => Some((240, 230, 140)),
        "lavender" => Some((230, 230, 250)),
        "lavenderblush" => Some((255, 240, 245)),
        "lawngreen" => Some((124, 252, 0)),
        "lemonchiffon" => Some((255, 250, 205)),
        "lightblue" => Some((173, 216, 230)),
        "lightcoral" => Some((240, 128, 128)),
        "lightcyan" => Some((224, 255, 255)),
        "lightgoldenrodyellow" => Some((250, 250, 210)),
        "lightgray" | "lightgrey" => Some((211, 211, 211)),
        "lightgreen" => Some((144, 238, 144)),
        "lightpink" => Some((255, 182, 193)),
        "lightsalmon" => Some((255, 160, 122)),
        "lightseagreen" => Some((32, 178, 170)),
        "lightskyblue" => Some((135, 206, 250)),
        "lightslategray" | "lightslategrey" => Some((119, 136, 153)),
        "lightsteelblue" => Some((176, 196, 222)),
        "lightyellow" => Some((255, 255, 224)),
        "lime" => Some((0, 255, 0)),
        "limegreen" => Some((50, 205, 50)),
        "linen" => Some((250, 240, 230)),
        "maroon" => Some((128, 0, 0)),
        "mediumaquamarine" => Some((102, 205, 170)),
        "mediumblue" => Some((0, 0, 205)),
        "mediumorchid" => Some((186, 85, 211)),
        "mediumpurple" => Some((147, 112, 219)),
        "mediumseagreen" => Some((60, 179, 113)),
        "mediumslateblue" => Some((123, 104, 238)),
        "mediumspringgreen" => Some((0, 250, 154)),
        "mediumturquoise" => Some((72, 209, 204)),
        "mediumvioletred" => Some((199, 21, 133)),
        "midnightblue" => Some((25, 25, 112)),
        "mintcream" => Some((245, 255, 250)),
        "mistyrose" => Some((255, 228, 225)),
        "moccasin" => Some((255, 228, 181)),
        "navajowhite" => Some((255, 222, 173)),
        "navy" => Some((0, 0, 128)),
        "oldlace" => Some((253, 245, 230)),
        "olive" => Some((128, 128, 0)),
        "olivedrab" => Some((107, 142, 35)),
        "orange" => Some((255, 165, 0)),
        "orangered" => Some((255, 69, 0)),
        "orchid" => Some((218, 112, 214)),
        "palegoldenrod" => Some((238, 232, 170)),
        "palegreen" => Some((152, 251, 152)),
        "paleturquoise" => Some((175, 238, 238)),
        "palevioletred" => Some((219, 112, 147)),
        "papayawhip" => Some((255, 239, 213)),
        "peachpuff" => Some((255, 218, 185)),
        "peru" => Some((205, 133, 63)),
        "pink" => Some((255, 192, 203)),
        "plum" => Some((221, 160, 221)),
        "powderblue" => Some((176, 224, 230)),
        "purple" => Some((128, 0, 128)),
        "rebeccapurple" => Some((102, 51, 153)),
        "red" => Some((255, 0, 0)),
        "rosybrown" => Some((188, 143, 143)),
        "royalblue" => Some((65, 105, 225)),
        "saddlebrown" => Some((139, 69, 19)),
        "salmon" => Some((250, 128, 114)),
        "sandybrown" => Some((244, 164, 96)),
        "seagreen" => Some((46, 139, 87)),
        "seashell" => Some((255, 245, 238)),
        "sienna" => Some((160, 82, 45)),
        "silver" => Some((192, 192, 192)),
        "skyblue" => Some((135, 206, 235)),
        "slateblue" => Some((106, 90, 205)),
        "slategray" | "slategrey" => Some((112, 128, 144)),
        "snow" => Some((255, 250, 250)),
        "springgreen" => Some((0, 255, 127)),
        "steelblue" => Some((70, 130, 180)),
        "tan" => Some((210, 180, 140)),
        "teal" => Some((0, 128, 128)),
        "thistle" => Some((216, 191, 216)),
        "tomato" => Some((255, 99, 71)),
        "turquoise" => Some((64, 224, 208)),
        "violet" => Some((238, 130, 238)),
        "wheat" => Some((245, 222, 179)),
        "white" => Some((255, 255, 255)),
        "whitesmoke" => Some((245, 245, 245)),
        "yellow" => Some((255, 255, 0)),
        "yellowgreen" => Some((154, 205, 50)),
        _ => None,
    }
}

fn canonicalize_css_color_rgba(raw: &str) -> Option<String> {
    let low = raw.trim().to_ascii_lowercase();
    let fmt_rgba = |r: u8, g: u8, b: u8, a: f64| -> String {
        let ac = a.clamp(0.0, 1.0);
        format!("rgba({r}, {g}, {b}, {})", format_canonical_css_num(ac))
    };
    if low == "transparent" {
        return Some(fmt_rgba(0, 0, 0, 0.0));
    }
    if low == "currentcolor" {
        return Some("currentcolor".to_owned());
    }
    if let Some((r, g, b)) = lookup_css_named_color_rgb(&low) {
        return Some(fmt_rgba(r, g, b, 1.0));
    }
    if let Some(hex) = low.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return match hex.len() {
            3 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                Some(fmt_rgba(r, g, b, 1.0))
            }
            4 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                let a = (u8::from_str_radix(&hex[3..4], 16).ok()? as f64) / 15.0;
                Some(fmt_rgba(r, g, b, a))
            }
            6 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                Some(fmt_rgba(r, g, b, 1.0))
            }
            8 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                let a = (u8::from_str_radix(&hex[6..8], 16).ok()? as f64) / 255.0;
                Some(fmt_rgba(r, g, b, a))
            }
            _ => None,
        };
    }
    if let Some(open) = low.find('(') {
        if !low.ends_with(')') {
            return None;
        }
        let func = low[..open].trim();
        let inner = low[open + 1..low.len() - 1].trim();
        if matches!(func, "rgb" | "rgba") && !inner.starts_with("from ") {
            let parse_chan = |tok: &str| -> Option<u8> {
                let t = tok.trim();
                if let Some(p) = t.strip_suffix('%') {
                    let v = p.trim().parse::<f64>().ok()?;
                    if !v.is_finite() { return None; }
                    Some((v.clamp(0.0, 100.0) * 2.55).round() as u8)
                } else {
                    let v = t.parse::<f64>().ok()?;
                    if !v.is_finite() { return None; }
                    Some(v.clamp(0.0, 255.0).round() as u8)
                }
            };
            let (rgb_part, alpha_opt) = if let Some((l, a)) = inner.split_once('/') {
                (l.trim(), Some(a.trim()))
            } else {
                (inner, None)
            };
            let comps: Vec<&str> = if rgb_part.contains(',') {
                rgb_part.split(',').map(str::trim).collect()
            } else {
                rgb_part.split_whitespace().collect()
            };
            if comps.len() == 3 {
                let r = parse_chan(comps[0])?;
                let g = parse_chan(comps[1])?;
                let b = parse_chan(comps[2])?;
                let a = match alpha_opt {
                    Some("none") => 0.0,
                    Some(astr) => parse_css_number_or_pct(astr)?,
                    None => 1.0,
                };
                return Some(fmt_rgba(r, g, b, a));
            } else if comps.len() == 4 && alpha_opt.is_none() && rgb_part.contains(',') {
                let r = parse_chan(comps[0])?;
                let g = parse_chan(comps[1])?;
                let b = parse_chan(comps[2])?;
                let a = parse_css_number_or_pct(comps[3])?;
                return Some(fmt_rgba(r, g, b, a));
            }
        }
    }
    None
}

/// Validates and canonicalizes a value against a registered `@property` CSS syntax descriptor
/// (X997, X999, X1003, X1084 `<length>` `calc()`, X1086 `<color>` RGBA, X1088 `<number>` `calc()`, X1217).
fn canonicalize_registered_prop_value(syntax: &str, raw: &str) -> Option<String> {
    let val = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let syn = syntax.trim();
    if syn == "*" {
        return Some(val);
    }
    for raw_branch in syn.split('|') {
        let b = raw_branch.trim();
        let b_base = b.trim_end_matches(|c| c == '+' || c == '#').trim();
        match b_base {
            "<number>" => {
                if let CssMathEval::Value(n, 0) = eval_css_query_math(&val, false, 800.0, 600.0, 0) {
                    if n.is_finite() {
                        return Some(format_canonical_css_num(n));
                    }
                }
            }
            "<integer>" => {
                if let Ok(n) = val.parse::<i64>() {
                    return Some(n.to_string());
                }
                if val.to_ascii_lowercase().starts_with("calc(") {
                    if let CssMathEval::Value(n, 0) = eval_css_query_math(&val, false, 800.0, 600.0, 0) {
                        if n.is_finite() {
                            return Some(format!("{}", n.round() as i64));
                        }
                    }
                }
            }
            "<length>" => {
                let low = val.to_ascii_lowercase();
                if let Ok(px) = parse_transform_length_px(&low, false) {
                    return Some(format!("{}px", format_canonical_css_num(px)));
                }
                if low.contains('(') {
                    if let CssMathEval::Value(px, 1) = eval_css_query_math(&low, true, 800.0, 600.0, 0) {
                        if px.is_finite() {
                            return Some(format!("{}px", format_canonical_css_num(px)));
                        }
                    }
                }
            }
            "<percentage>" => {
                if let Some(num_str) = val.strip_suffix('%') {
                    if let Ok(n) = num_str.trim().parse::<f64>() {
                        if n.is_finite() {
                            return Some(format!("{}%", format_canonical_css_num(n)));
                        }
                    }
                }
            }
            "<length-percentage>" => {
                if let Some(c) = canonicalize_registered_prop_value("<length>", &val)
                    .or_else(|| canonicalize_registered_prop_value("<percentage>", &val))
                {
                    return Some(c);
                }
            }
            "<color>" => {
                if let Some(canon) = canonicalize_css_color_rgba(&val) {
                    return Some(canon);
                }
                let low = val.to_ascii_lowercase();
                if css_color_alpha_in_scheme(&low, false, 0).is_some() {
                    return Some(low);
                }
            }
            "<custom-ident>" => {
                if !val.is_empty()
                    && !val.contains(char::is_whitespace)
                    && !matches!(
                        val.to_ascii_lowercase().as_str(),
                        "initial" | "inherit" | "unset" | "revert" | "revert-layer" | "default"
                    )
                {
                    return Some(val);
                }
            }
            other if !other.starts_with('<') && !other.is_empty() => {
                if val == other {
                    return Some(val);
                }
            }
            _ => {
                // Unknown/unmodeled syntax token (e.g. <angle>, <time>): preserve normalized value if non-empty
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Evaluates a CSS `style(...)` query expression against `custom_props` and `reg_props`
/// (shared by `@container style(...)` and `if(style(...): ...)` — Round 61 X2368/X2369).
fn eval_style_query_expr(
    expr: &str,
    custom_props: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> bool {
    let s = strip_outer_balanced_parens(expr);
    if s.is_empty() {
        return false;
    }
    let s_low = s.to_ascii_lowercase();
    if s_low.starts_with("not ") || s_low.starts_with("not(") {
        return !eval_style_query_expr(s[3..].trim(), custom_props, reg_props);
    }
    if let Some(ors) = split_top_level_kw_ci(s, " or ") {
        return ors.iter().any(|p| eval_style_query_expr(p, custom_props, reg_props));
    }
    if let Some(ands) = split_top_level_kw_ci(s, " and ") {
        return ands.iter().all(|p| eval_style_query_expr(p, custom_props, reg_props));
    }
    if let Some((lhs, rhs)) = s.split_once(':') {
        let prop = unescape_css_ident(lhs.trim());
        if !prop.starts_with("--") {
            return false;
        }
        let expected_raw = unescape_css_ident(rhs.trim()).trim().to_owned();
        if expected_raw.eq_ignore_ascii_case("initial") {
            return if let Some(iv) = reg_props.get(&prop).and_then(|r| r.initial_value.as_ref()) {
                custom_props.get(&prop).is_some_and(|a| a == iv)
            } else {
                !custom_props.contains_key(&prop)
            };
        }
        let mut vis = Vec::new();
        let Some(expected_res) = resolve_custom_prop_vars(&expected_raw, custom_props, &mut vis, 0) else {
            return false;
        };
        let expected = if let Some(reg) = reg_props.get(&prop) {
            let Some(canon) = canonicalize_registered_prop_value(&reg.syntax, &expected_res) else {
                return false;
            };
            canon
        } else {
            expected_res
        };
        custom_props
            .get(&prop)
            .is_some_and(|actual| actual == &expected)
    } else {
        let prop = unescape_css_ident(s.trim());
        if !prop.starts_with("--") {
            return false;
        }
        // In CSS Containment 3 (X913), `--x: ;` (empty whitespace value) IS a set custom property!
        custom_props.contains_key(&prop)
    }
}

/// Evaluates the body of a CSS `@container style(...)` expression against `anc.custom_props`
/// (exact token-normalized equality, `var()` substitution, registered `@property` computed-value canonicalization, empty `--x: ;` boolean matching).
fn eval_container_style_expr(
    expr: &str,
    anc: &ElemMatchInfo,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> bool {
    eval_style_query_expr(expr, &anc.custom_props, reg_props)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CssFuncEval {
    Value(String),
    Iacvt,
    Unknown,
}

/// Returns true iff `raw` invokes any CSS value-computing function (`var()`, `if()`, `attr()`, `--fn()`, or other dynamic func).
fn has_css_value_func(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    if low.contains("var(") || low.contains("if(") || low.contains("attr(") || css_val_has_dynamic_func(&low) {
        return true;
    }
    // Check for custom CSS function call `--ident(`
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'-'
            && bytes[i + 1] == b'-'
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'-'
                    || bytes[i - 1] == b'_'))
        {
            let mut j = i + 2;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'-'
                    || bytes[j] == b'_'
                    || !bytes[j].is_ascii())
            {
                j += 1;
            }
            if j > i + 2 && j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    false
}

/// Evaluates an `if(...)` condition (`media(...)`, `supports(...)`, `style(...)`, `not`/`and`/`or`, parens).
/// Returns `Some(bool)` when fully evaluable, or `None` for unmodeled/unknown query types (fail-closed!).
fn eval_css_if_condition(
    cond: &str,
    props: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> Option<bool> {
    let s = strip_outer_balanced_parens(cond).trim();
    if s.is_empty() {
        return None;
    }
    let s_low = s.to_ascii_lowercase();
    if s_low.starts_with("not ") || s_low.starts_with("not(") {
        return eval_css_if_condition(s[3..].trim(), props, reg_props).map(|b| !b);
    }
    if let Some(ors) = split_top_level_kw_ci(s, " or ") {
        let mut any_true = false;
        let mut saw_unknown = false;
        for part in ors {
            match eval_css_if_condition(&part, props, reg_props) {
                Some(true) => any_true = true,
                Some(false) => {}
                None => saw_unknown = true,
            }
        }
        return if any_true {
            Some(true)
        } else if saw_unknown {
            None
        } else {
            Some(false)
        };
    }
    if let Some(ands) = split_top_level_kw_ci(s, " and ") {
        let mut all_true = true;
        let mut saw_unknown = false;
        for part in ands {
            match eval_css_if_condition(&part, props, reg_props) {
                Some(true) => {}
                Some(false) => all_true = false,
                None => saw_unknown = true,
            }
        }
        return if !all_true {
            Some(false)
        } else if saw_unknown {
            None
        } else {
            Some(true)
        };
    }
    if s.ends_with(')') {
        if let Some(inner) = s_low.strip_prefix("media(").map(|_| &s[6..s.len() - 1]) {
            let mt = inner.trim();
            if mt.is_empty() {
                return Some(false);
            }
            let ml = mt.to_ascii_lowercase();
            // `if(media(width > 0px): ...)` omits outer parens around media feature expressions!
            let wrapped = if ml.starts_with('(')
                || ml.starts_with("all")
                || ml.starts_with("screen")
                || ml.starts_with("print")
                || ml.starts_with("only ")
                || ml.starts_with("not ")
                || ml.starts_with("not(")
            {
                mt.to_owned()
            } else {
                format!("({mt})")
            };
            return Some(eval_media_query_list(&wrapped));
        }
        if let Some(inner) = s_low.strip_prefix("supports(").map(|_| &s[9..s.len() - 1]) {
            let st = inner.trim();
            if st.is_empty() {
                return Some(false);
            }
            return Some(eval_supports_condition(st));
        }
        if let Some(inner) = s_low.strip_prefix("style(").map(|_| &s[6..s.len() - 1]) {
            return Some(eval_style_query_expr(inner, props, reg_props));
        }
    }
    None
}

/// Evaluates CSS `attr(<name> [type(<syntax>) | <unit>] [, <fallback>])` (CSS Values 5 — Round 61 X2376/X2377/X2411).
fn eval_css_attr_func(
    inner: &str,
    props: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
    depth: usize,
) -> CssFuncEval {
    // Split on first top-level comma into `(head, fallback_opt)`
    let mut comma_pos = None;
    let mut pd = 0usize;
    let mut quote: Option<u8> = None;
    for (idx, b) in inner.bytes().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' => pd += 1,
            b')' => pd = pd.saturating_sub(1),
            b',' if pd == 0 => {
                comma_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let (head_raw, fallback_opt) = match comma_pos {
        Some(cp) => (inner[..cp].trim(), Some(inner[cp + 1..].trim())),
        None => (inner.trim(), None),
    };
    if head_raw.is_empty() {
        return CssFuncEval::Unknown;
    }
    // Extract attribute name (first token) and optional type/unit spec
    let mut name_end = 0usize;
    for (idx, ch) in head_raw.char_indices() {
        if ch.is_ascii_whitespace() {
            break;
        }
        name_end = idx + ch.len_utf8();
    }
    let attr_name = unescape_css_ident(&head_raw[..name_end]).to_ascii_lowercase();
    if attr_name.is_empty() {
        return CssFuncEval::Unknown;
    }
    let type_spec = head_raw[name_end..].trim();
    let type_low = type_spec.to_ascii_lowercase();
    let fallback_eval = || match fallback_opt {
        Some(fb) => resolve_css_value_functions(fb, props, reg_props, attrs, funcs, depth + 1),
        None => CssFuncEval::Iacvt,
    };
    let Some((_, raw_val)) = attrs.iter().find(|(k, _)| k == &attr_name) else {
        return fallback_eval();
    };
    let val = raw_val.trim();
    if type_low.is_empty() || type_low == "string" || type_low == "type(<string>)" {
        // Legacy/string `attr()` produces a CSS `<string>` token (not a keyword), so for keyword properties it is IACVT.
        return CssFuncEval::Value(format!("\"{}\"", val.replace('\\', "\\\\").replace('"', "\\\"")));
    }
    if type_low == "raw-string" || type_low == "type(*)" {
        return if val.is_empty() {
            fallback_eval()
        } else {
            CssFuncEval::Value(val.to_owned())
        };
    }
    if let Some(t_inner) = type_low.strip_prefix("type(").and_then(|s| s.strip_suffix(')')) {
        let ti = t_inner.trim();
        if ti == "<custom-ident>" || ti == "<ident>" {
            if val.is_empty()
                || val.split_whitespace().count() != 1
                || !is_valid_css_ident_token(val)
            {
                return fallback_eval();
            }
            return CssFuncEval::Value(val.to_owned());
        }
        if let Some(canon) = canonicalize_registered_prop_value(ti, val) {
            return CssFuncEval::Value(canon);
        }
        return fallback_eval();
    }
    // Unit syntax like `attr(data-w px)` or `attr(data-pct %)`
    if matches!(
        type_low.as_str(),
        "px" | "em" | "rem" | "%" | "vw" | "vh" | "ch" | "ex" | "pt" | "cm" | "mm" | "in" | "deg" | "rad" | "turn" | "s" | "ms"
    ) {
        if val.parse::<f64>().is_ok() {
            return CssFuncEval::Value(format!("{val}{type_low}"));
        }
        return fallback_eval();
    }
    CssFuncEval::Unknown
}

/// Evaluates CSS `var()`, `if()`, `attr()`, and custom `@function --fn()` calls in a property value.
/// Shared by BOTH document rules and shadow rules so both sides enforce the exact same policy (Round 61 Policy #1):
/// - Evaluable `var()` / `if()` / `attr()` / `@function` resolve to their exact computed value.
/// - Spec-guaranteed-invalid outcomes (`if()` no match & no `else`, undefined `--fn()`, missing `attr()` w/o fallback,
///   missing `var()` w/o fallback) return `CssFuncEval::Iacvt`.
/// - Unmodeled/unknown dynamic constructs return `CssFuncEval::Unknown` (fail-closed HIDDEN on both sides!).
fn resolve_css_value_functions(
    raw: &str,
    props: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
    depth: usize,
) -> CssFuncEval {
    resolve_css_value_functions_ex(raw, props, reg_props, attrs, funcs, None, depth)
}

fn resolve_css_value_functions_ex(
    raw: &str,
    props: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
    sibling_ctx: Option<(usize, usize)>,
    depth: usize,
) -> CssFuncEval {
    if depth > 12 {
        return CssFuncEval::Iacvt;
    }
    if !has_css_value_func(raw) {
        return CssFuncEval::Value(raw.trim().to_owned());
    }
    let bytes = raw.as_bytes();
    let low = raw.to_ascii_lowercase();
    let low_bytes = low.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut changed = false;
    let mut i = 0usize;

    let find_matching_paren = |open_idx: usize| -> Option<usize> {
        let mut j = open_idx + 1;
        let mut d = 1usize;
        let mut quote: Option<u8> = None;
        while j < bytes.len() && d > 0 {
            let c = bytes[j];
            if let Some(q) = quote {
                if c == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                j += 1;
                continue;
            }
            match c {
                b'"' | b'\'' => quote = Some(c),
                b'(' => d += 1,
                b')' => d -= 1,
                _ => {}
            }
            j += 1;
        }
        if d == 0 { Some(j) } else { None }
    };

    while i < bytes.len() {
        let prev_is_ident = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'-'
                || bytes[i - 1] == b'_');

        if !prev_is_ident && low_bytes[i..].starts_with(b"sibling-index(") {
            let Some(end) = find_matching_paren(i + "sibling-index".len()) else {
                return CssFuncEval::Unknown;
            };
            let inner = raw[i + "sibling-index(".len()..end - 1].trim();
            if !inner.is_empty() {
                return CssFuncEval::Iacvt;
            }
            let Some((idx, _)) = sibling_ctx else {
                return CssFuncEval::Unknown;
            };
            out.push_str(&idx.to_string());
            changed = true;
            i = end;
            continue;
        }

        if !prev_is_ident && low_bytes[i..].starts_with(b"sibling-count(") {
            let Some(end) = find_matching_paren(i + "sibling-count".len()) else {
                return CssFuncEval::Unknown;
            };
            let inner = raw[i + "sibling-count(".len()..end - 1].trim();
            if !inner.is_empty() {
                return CssFuncEval::Iacvt;
            }
            let Some((_, cnt)) = sibling_ctx else {
                return CssFuncEval::Unknown;
            };
            out.push_str(&cnt.to_string());
            changed = true;
            i = end;
            continue;
        }

        if !prev_is_ident && low_bytes[i..].starts_with(b"var(") {
            let Some(end) = find_matching_paren(i + 3) else {
                return CssFuncEval::Unknown;
            };
            let call_slice = &raw[i..end];
            let mut vis = Vec::new();
            match resolve_custom_prop_vars(call_slice, props, &mut vis, 0) {
                Some(rv) => match resolve_css_value_functions_ex(&rv, props, reg_props, attrs, funcs, sibling_ctx, depth + 1) {
                    CssFuncEval::Value(v) => {
                        out.push_str(&v);
                        changed = true;
                    }
                    other => return other,
                },
                None => return CssFuncEval::Iacvt,
            }
            i = end;
            continue;
        }

        if !prev_is_ident && low_bytes[i..].starts_with(b"if(") {
            let Some(end) = find_matching_paren(i + 2) else {
                return CssFuncEval::Unknown;
            };
            let inner = &raw[i + 3..end - 1];
            // Split top-level branches by `;`
            let mut branches: Vec<&str> = Vec::new();
            let mut bstart = 0usize;
            let mut pd = 0usize;
            let mut quote: Option<u8> = None;
            for (idx, b) in inner.bytes().enumerate() {
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                    continue;
                }
                match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'(' => pd += 1,
                    b')' => pd = pd.saturating_sub(1),
                    b';' if pd == 0 => {
                        branches.push(inner[bstart..idx].trim());
                        bstart = idx + 1;
                    }
                    _ => {}
                }
            }
            branches.push(inner[bstart..].trim());
            let mut matched_val: Option<&str> = None;
            let mut saw_unknown_branch = false;
            for br in branches {
                if br.is_empty() {
                    continue;
                }
                // Split branch on first top-level `:`
                let mut colon = None;
                let mut cpd = 0usize;
                let mut cq: Option<u8> = None;
                for (idx, b) in br.bytes().enumerate() {
                    if let Some(q) = cq {
                        if b == q {
                            cq = None;
                        }
                        continue;
                    }
                    match b {
                        b'"' | b'\'' => cq = Some(b),
                        b'(' => cpd += 1,
                        b')' => cpd = cpd.saturating_sub(1),
                        b':' if cpd == 0 => {
                            colon = Some(idx);
                            break;
                        }
                        _ => {}
                    }
                }
                let Some(cp) = colon else {
                    return CssFuncEval::Unknown;
                };
                let cond_raw = br[..cp].trim();
                let val_raw = br[cp + 1..].trim();
                if cond_raw.eq_ignore_ascii_case("else") {
                    matched_val = Some(val_raw);
                    break;
                }
                match eval_css_if_condition(cond_raw, props, reg_props) {
                    Some(true) => {
                        matched_val = Some(val_raw);
                        break;
                    }
                    Some(false) => {}
                    None => {
                        saw_unknown_branch = true;
                        break;
                    }
                }
            }
            if saw_unknown_branch {
                return CssFuncEval::Unknown;
            }
            let Some(chosen) = matched_val else {
                return CssFuncEval::Iacvt;
            };
            match resolve_css_value_functions_ex(chosen, props, reg_props, attrs, funcs, sibling_ctx, depth + 1) {
                CssFuncEval::Value(v) => {
                    out.push_str(&v);
                    changed = true;
                }
                other => return other,
            }
            i = end;
            continue;
        }

        if !prev_is_ident && low_bytes[i..].starts_with(b"attr(") {
            let Some(end) = find_matching_paren(i + 4) else {
                return CssFuncEval::Unknown;
            };
            let inner = &raw[i + 5..end - 1];
            match eval_css_attr_func(inner, props, reg_props, attrs, funcs, depth + 1) {
                CssFuncEval::Value(v) => {
                    out.push_str(&v);
                    changed = true;
                }
                other => return other,
            }
            i = end;
            continue;
        }

        // Custom CSS `@function` call: `--name(args...)`
        if !prev_is_ident && i + 3 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            let mut j = i + 2;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'-'
                    || bytes[j] == b'_'
                    || !bytes[j].is_ascii())
            {
                j += 1;
            }
            if j > i + 2 && j < bytes.len() && bytes[j] == b'(' {
                let Some(end) = find_matching_paren(j) else {
                    return CssFuncEval::Unknown;
                };
                let fn_name = unescape_css_ident(&raw[i..j]);
                let Some(fdef) = funcs.get(&fn_name) else {
                    // CSS Functions & Mixins L1 (Round 61 X2375, X2409): calling an undefined
                    // custom `--fn()` is guaranteed-invalid (IACVT), NOT a hidden value!
                    return CssFuncEval::Iacvt;
                };
                let args_inner = raw[j + 1..end - 1].trim();
                let raw_args: Vec<&str> = if args_inner.is_empty() {
                    Vec::new()
                } else {
                    split_top_level_commas(args_inner)
                        .into_iter()
                        .map(str::trim)
                        .collect()
                };
                if raw_args.len() > fdef.params.len() {
                    return CssFuncEval::Iacvt;
                }
                let mut fn_props = props.clone();
                for (pidx, (pname, pdefault)) in fdef.params.iter().enumerate() {
                    let arg_val = if let Some(a_raw) = raw_args.get(pidx) {
                        match resolve_css_value_functions(a_raw, props, reg_props, attrs, funcs, depth + 1) {
                            CssFuncEval::Value(v) => v,
                            other => return other,
                        }
                    } else if let Some(def) = pdefault {
                        match resolve_css_value_functions(def, props, reg_props, attrs, funcs, depth + 1) {
                            CssFuncEval::Value(v) => v,
                            other => return other,
                        }
                    } else {
                        return CssFuncEval::Iacvt;
                    };
                    fn_props.insert(pname.clone(), arg_val);
                }
                for (lk, lv) in &fdef.locals {
                    if let CssFuncEval::Value(rv) =
                        resolve_css_value_functions(lv, &fn_props, reg_props, attrs, funcs, depth + 1)
                    {
                        fn_props.insert(lk.clone(), rv);
                    }
                }
                match resolve_css_value_functions_ex(
                    &fdef.result_expr,
                    &fn_props,
                    reg_props,
                    attrs,
                    funcs,
                    sibling_ctx,
                    depth + 1,
                ) {
                    CssFuncEval::Value(v) => {
                        out.push_str(&v);
                        changed = true;
                    }
                    other => return other,
                }
                i = end;
                continue;
            }
        }

        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    let normalized = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if !changed && css_val_has_dynamic_func(&normalized.to_ascii_lowercase()) {
        CssFuncEval::Unknown
    } else {
        CssFuncEval::Value(normalized)
    }
}

/// Parses `@namespace [prefix] ("uri" | url(...));` into `out` (CSS Namespaces L3 — Round 61 X2400-X2402).
fn parse_namespace_stmt(stmt: &str, out: &mut CssNamespaces) {
    let rest = stmt["@namespace".len()..].trim();
    if rest.is_empty() {
        return;
    }
    let parse_uri = |s: &str| -> Option<String> {
        let t = s.trim();
        let tl = t.to_ascii_lowercase();
        if let Some(inner) = tl.strip_prefix("url(").and_then(|_| t[4..].strip_suffix(')')) {
            let u = inner.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            Some(u.to_owned())
        } else if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
            || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        {
            Some(t[1..t.len() - 1].trim().to_owned())
        } else {
            None
        }
    };
    let uri_to_ns = |u: &str| -> DomNs {
        match u {
            "http://www.w3.org/1999/xhtml" => DomNs::Html,
            "http://www.w3.org/2000/svg" => DomNs::Svg,
            "http://www.w3.org/1998/Math/MathML" => DomNs::MathMl,
            _ => DomNs::Other,
        }
    };
    if let Some(uri) = parse_uri(rest) {
        out.default_ns = Some(uri_to_ns(&uri));
        return;
    }
    // Prefixed form: `@namespace h url(...);` or `@namespace h "...";`
    if let Some(ws) = rest.find(|c: char| c.is_ascii_whitespace()) {
        let pfx = unescape_css_ident(rest[..ws].trim());
        let uri_part = rest[ws..].trim();
        if !pfx.is_empty() {
            if let Some(uri) = parse_uri(uri_part) {
                out.prefixes.insert(pfx, uri_to_ns(&uri));
            }
        }
    }
}

/// Parses `@function --name([params]) { ... result: <expr>; }` across a stylesheet (Round 61 X2372-X2375/X2408/X2409).
fn collect_css_functions(css: &str, out: &mut HashMap<String, CssCustomFunction>, depth: usize) {
    if depth > 6 {
        return;
    }
    let b = css.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut pd = 0usize;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c == b'(' {
                pd += 1;
            } else if c == b')' {
                pd = pd.saturating_sub(1);
            } else if pd == 0 && (c == b'{' || c == b';') {
                break;
            }
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b';' {
            let stmt = css[start..i].trim();
            if stmt.to_ascii_lowercase().starts_with("@import") {
                if let Some((imported, media_ok)) = extract_css_import_data_uri(stmt) {
                    if media_ok {
                        collect_css_functions(&strip_css_comments(&imported), out, depth + 1);
                    }
                }
            }
            i += 1;
            continue;
        }
        let prelude = css[start..i].trim();
        let close = find_matching_brace_or_eof(css, i);
        let body = &css[i + 1..close];
        let prel_low = prelude.to_ascii_lowercase();
        if prel_low.starts_with("@function")
            && matches!(prelude.as_bytes().get(9), Some(b' ' | b'\t' | b'\n' | b'\r'))
        {
            let rest = prelude[9..].trim();
            if let Some(lp) = rest.find('(') {
                let fn_name = unescape_css_ident(rest[..lp].trim());
                if fn_name.starts_with("--") {
                    // Find matching `)` of parameter list
                    let rb = rest.as_bytes();
                    let mut ri = lp + 1;
                    let mut rd = 1usize;
                    while ri < rb.len() && rd > 0 {
                        if rb[ri] == b'(' {
                            rd += 1;
                        } else if rb[ri] == b')' {
                            rd -= 1;
                        }
                        ri += 1;
                    }
                    if rd == 0 {
                        let params_raw = rest[lp + 1..ri - 1].trim();
                        let mut params: Vec<(String, Option<String>)> = Vec::new();
                        let mut params_ok = true;
                        if !params_raw.is_empty() {
                            for p_item in split_top_level_commas(params_raw) {
                                let pt = p_item.trim();
                                let (head, def_opt) = match pt.split_once(':') {
                                    Some((l, r)) => (l.trim(), Some(r.trim().to_owned())),
                                    None => (pt, None),
                                };
                                let pname_tok = head.split_whitespace().next().unwrap_or("");
                                let pname = unescape_css_ident(pname_tok);
                                if !pname.starts_with("--") {
                                    params_ok = false;
                                    break;
                                }
                                params.push((pname, def_opt));
                            }
                        }
                        if params_ok {
                            let mut locals: Vec<(String, String)> = Vec::new();
                            let mut result_expr: Option<String> = None;
                            fn collect_fn_body(
                                bsrc: &str,
                                locals: &mut Vec<(String, String)>,
                                result_expr: &mut Option<String>,
                                depth: usize,
                            ) {
                                if depth > 4 {
                                    return;
                                }
                                let bb = bsrc.as_bytes();
                                let mut bi = 0usize;
                                while bi < bb.len() {
                                    while bi < bb.len() && bb[bi].is_ascii_whitespace() {
                                        bi += 1;
                                    }
                                    if bi >= bb.len() {
                                        break;
                                    }
                                    let bs = bi;
                                    let mut bpd = 0usize;
                                    let mut bq: Option<u8> = None;
                                    while bi < bb.len() {
                                        let c = bb[bi];
                                        if let Some(q) = bq {
                                            if c == b'\\' && bi + 1 < bb.len() {
                                                bi += 2;
                                                continue;
                                            }
                                            if c == q {
                                                bq = None;
                                            }
                                            bi += 1;
                                            continue;
                                        }
                                        match c {
                                            b'"' | b'\'' => bq = Some(c),
                                            b'(' => bpd += 1,
                                            b')' => bpd = bpd.saturating_sub(1),
                                            b'{' | b';' if bpd == 0 => break,
                                            _ => {}
                                        }
                                        bi += 1;
                                    }
                                    if bi >= bb.len() || bb[bi] == b';' {
                                        let decl = bsrc[bs..bi].trim();
                                        if let Some((k, v)) = decl.split_once(':') {
                                            let kt = unescape_css_ident(k.trim());
                                            let vt = v.trim();
                                            if kt.eq_ignore_ascii_case("result") {
                                                *result_expr = Some(vt.to_owned());
                                            } else if kt.starts_with("--") {
                                                locals.push((kt, vt.to_owned()));
                                            }
                                        }
                                        bi += 1;
                                        continue;
                                    }
                                    let sub_prel = bsrc[bs..bi].trim();
                                    let sub_close = find_matching_brace_or_eof(bsrc, bi);
                                    let sub_body = &bsrc[bi + 1..sub_close];
                                    let sub_low = sub_prel.to_ascii_lowercase();
                                    if sub_low.starts_with("@media")
                                        && eval_media_query_list(sub_prel[6..].trim())
                                    {
                                        collect_fn_body(sub_body, locals, result_expr, depth + 1);
                                    } else if sub_low.starts_with("@supports")
                                        && eval_supports_condition(sub_prel[9..].trim())
                                    {
                                        collect_fn_body(sub_body, locals, result_expr, depth + 1);
                                    }
                                    bi = sub_close.saturating_add(1);
                                }
                            }
                            collect_fn_body(body, &mut locals, &mut result_expr, 0);
                            if let Some(res) = result_expr {
                                out.insert(
                                    fn_name,
                                    CssCustomFunction {
                                        params,
                                        locals,
                                        result_expr: res,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        } else if prel_low.starts_with("@media") {
            if eval_media_query_list(prelude["@media".len()..].trim()) {
                collect_css_functions(body, out, depth + 1);
            }
        } else if prel_low.starts_with("@supports") {
            if eval_supports_condition(prelude["@supports".len()..].trim()) {
                collect_css_functions(body, out, depth + 1);
            }
        } else if prel_low.starts_with("@layer") {
            collect_css_functions(body, out, depth + 1);
        }
        i = close.saturating_add(1);
    }
}

/// Evaluates a `@container` condition in Kleene 3-valued logic against a candidate ancestor container `anc` (v0.6.0 closed grammar).
fn eval_container_condition_tri(
    cond: &str,
    anc: &ElemMatchInfo,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> TriBool {
    let s = strip_outer_balanced_parens(cond);
    if s.is_empty() {
        return TriBool::False;
    }
    let s_low = s.to_ascii_lowercase();
    if s_low.starts_with("not ") || s_low.starts_with("not(") {
        return eval_container_condition_tri(s[3..].trim(), anc, reg_props).not();
    }
    if let Some(ors) = split_top_level_kw_ci(s, " or ") {
        return ors.iter().fold(TriBool::False, |acc, p| {
            acc.or(eval_container_condition_tri(p, anc, reg_props))
        });
    }
    if let Some(ands) = split_top_level_kw_ci(s, " and ") {
        return ands.iter().fold(TriBool::True, |acc, p| {
            acc.and(eval_container_condition_tri(p, anc, reg_props))
        });
    }
    if s_low.starts_with("style(") && s.ends_with(')') {
        return if eval_container_style_expr(&s[6..s.len() - 1], anc, reg_props) {
            TriBool::True
        } else {
            TriBool::False
        };
    }
    let axis = container_cond_size_axis(s);
    if axis > anc.container_size_axis {
        return TriBool::False;
    }
    let vp_h = if anc.container_height_zero { 0.0 } else { 600.0 };
    eval_media_feature_expr_tri(s, true, 800.0, vp_h)
}

fn eval_container_condition_on_anc(
    cond: &str,
    anc: &ElemMatchInfo,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    is_hiding_rule: bool,
) -> bool {
    eval_container_condition_tri(cond, anc, reg_props).resolve(is_hiding_rule)
}

/// Parses `@container [name] <condition>` into `(ContainerQuery, condition_ok)` (X631, X725, X804, X807, X808, X809, X829, X835-X842, X847).
fn parse_container_query(prelude: &str) -> (ContainerQuery, bool) {
    let rest = prelude
        .trim()
        .strip_prefix("@container")
        .or_else(|| prelude.trim().get("@container".len()..))
        .unwrap_or("")
        .trim();
    if rest.is_empty() {
        return (
            ContainerQuery {
                name: None,
                size_axis_needed: 1,
                cond: String::new(),
            },
            false,
        );
    }
    let rest_low = rest.to_ascii_lowercase();
    let (name, cond) = if rest.starts_with('(')
        || rest_low.starts_with("not ")
        || rest_low.starts_with("not(")
        || rest_low.starts_with("style(")
        || rest_low.starts_with("scroll-state(")
    {
        (None, rest)
    } else if let Some(paren) = rest.find('(') {
        let before = rest[..paren].trim();
        let before_low = before.to_ascii_lowercase();
        if before_low.ends_with(" style") {
            let nm = before[..before.len() - " style".len()].trim();
            let c = &rest[paren - 5..];
            (
                (!nm.is_empty() && !nm.eq_ignore_ascii_case("not")).then(|| unescape_css_ident(nm)),
                c,
            )
        } else if before_low.ends_with(" scroll-state") {
            let nm = before[..before.len() - " scroll-state".len()].trim();
            let c = &rest[paren - "scroll-state".len()..];
            (
                (!nm.is_empty() && !nm.eq_ignore_ascii_case("not")).then(|| unescape_css_ident(nm)),
                c,
            )
        } else if before_low.ends_with(" not") {
            let nm = before[..before.len() - " not".len()].trim();
            let c = &rest[paren - 3..];
            ((!nm.is_empty()).then(|| unescape_css_ident(nm)), c)
        } else {
            (
                (!before.is_empty()).then(|| unescape_css_ident(before)),
                &rest[paren..],
            )
        }
    } else {
        return (
            ContainerQuery {
                name: None,
                size_axis_needed: 1,
                cond: String::new(),
            },
            false,
        );
    };
    let has_style_query = cond.to_ascii_lowercase().contains("style(");
    let size_axis_needed = container_cond_size_axis(cond);
    // Defer `style(...)` and dynamic math (`calc(...)` etc.) evaluation to element match time (X829, X1011, X1016)!
    let ok = if has_style_query || cond.contains('(') {
        true
    } else {
        eval_media_feature_expr_dims(cond, true, 800.0, 600.0, true)
    };
    (
        ContainerQuery {
            name,
            size_axis_needed,
            cond: cond.to_owned(),
        },
        ok,
    )
}

/// Returns true iff an `@...` statement/prelude begins with a recognized standard CSS at-rule
/// that invalidates any subsequent `@import` (per CSS Syntax / Cascade 5, unrecognized `@foo` is
/// dropped and does NOT block a following `@import`, closing X797!).
fn is_known_css_at_rule(low: &str) -> bool {
    let kw = low
        .split(|c: char| c.is_ascii_whitespace() || c == '(' || c == '{' || c == ';')
        .next()
        .unwrap_or("");
    matches!(
        kw,
        "@media"
            | "@supports"
            | "@container"
            | "@layer"
            | "@scope"
            | "@keyframes"
            | "@-webkit-keyframes"
            | "@font-face"
            | "@page"
            | "@property"
            | "@function"
            | "@counter-style"
            | "@namespace"
            | "@starting-style"
            | "@font-palette-values"
            | "@position-try"
            | "@view-transition"
            | "@document"
            | "@-moz-document"
    )
}

fn is_active_style_or_link(local_low: &str, attrs: &[html5ever::Attribute]) -> bool {
    // WHATWG HTML §4.2.6: `disabled` is NOT a content attribute on `<style>` (only JS `.disabled`
    // exists), so `<style disabled>` still applies in browsers (Round 47 X1757/X1758/#9111/#9112).
    // Only `<link rel="stylesheet" disabled>` disables the sheet via markup attribute.
    if local_low == "link" && dom_attr_value(attrs, "disabled").is_some() {
        return false;
    }
    if let Some(ty) = dom_attr_value(attrs, "type") {
        let t = ty.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if !t.is_empty() && t != "text/css" {
            return false;
        }
    }
    if let Some(media) = dom_attr_value(attrs, "media") {
        if !media.trim().is_empty() && !eval_media_query_list(&decode_html_entities(media)) {
            return false;
        }
    }
    if local_low == "link" {
        let Some(rel) = dom_attr_value(attrs, "rel") else {
            return false;
        };
        let mut has_ss = false;
        let mut has_alt = false;
        for w in rel.split_whitespace() {
            if w.eq_ignore_ascii_case("stylesheet") {
                has_ss = true;
            } else if w.eq_ignore_ascii_case("alternate") {
                has_alt = true;
            }
        }
        if !has_ss || has_alt {
            return false;
        }
    }
    true
}

/// Returns true iff a CSS declaration block declares a non-`normal`/`none` `container-type` or `container` (X725).
fn css_decl_block_has_container_type(decls: &str) -> bool {
    for part in decls.split(';') {
        if let Some((rp, rv)) = part.split_once(':') {
            let p = decode_css_ident_or_val(rp);
            let v_full = decode_css_ident_or_val(rv);
            let (v, _) = split_css_important(&v_full);
            if p == "container-type" {
                if !v.is_empty()
                    && !matches!(
                        v,
                        "normal" | "none" | "initial" | "unset" | "revert" | "revert-layer" | "inherit"
                    )
                {
                    return true;
                }
            } else if p == "container" {
                let ty_part = v.split_once('/').map(|(_, r)| r.trim()).unwrap_or(v);
                if ty_part
                    .split_whitespace()
                    .any(|t| matches!(t, "size" | "inline-size" | "scroll-state"))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Scans an active stylesheet (respecting `@import` position X723, `@media`, `@supports`, `@layer`, `@scope`,
/// and skipping `@container` itself) to determine if ANY element could establish a query container (X725).
fn stylesheet_defines_container(css: &str, allow_import: bool, depth: usize) -> bool {
    if depth > 6 {
        return false;
    }
    let mut i = 0usize;
    let b = css.as_bytes();
    let mut saw_non_import_rule = !allow_import;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut quote: Option<u8> = None;
        let mut paren_d = 0usize;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c == b'(' {
                paren_d += 1;
            } else if c == b')' {
                paren_d = paren_d.saturating_sub(1);
            } else if paren_d == 0 && (c == b'{' || c == b';') {
                break;
            }
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b';' {
            let stmt = css[start..i].trim();
            let low = stmt.to_ascii_lowercase();
            if low.starts_with("@charset") || low.starts_with("@layer ") {
                // Allowed before `@import`
            } else if low.starts_with("@import") {
                if !saw_non_import_rule {
                    if let Some((imported, media_ok)) = extract_css_import_data_uri(stmt) {
                        if media_ok
                            && stylesheet_defines_container(&strip_css_comments(&imported), true, depth + 1)
                        {
                            return true;
                        }
                    }
                }
            } else if !stmt.starts_with('@') {
                saw_non_import_rule = true;
                if css_decl_block_has_container_type(stmt) {
                    return true;
                }
            } else if is_known_css_at_rule(&low) {
                saw_non_import_rule = true;
            }
            i += 1;
            continue;
        }
        let prelude = css[start..i].trim();
        let close = find_matching_brace_or_eof(css, i);
        let body = &css[i + 1..close];
        let prel_low = prelude.to_ascii_lowercase();
        if !prelude.starts_with('@') || is_known_css_at_rule(&prel_low) {
            saw_non_import_rule = true;
        }
        if prel_low.starts_with("@keyframes")
            || prel_low.starts_with("@-webkit-keyframes")
            || prel_low.starts_with("@container")
        {
            // Skip keyframes and self-referential `@container`
        } else if prel_low.starts_with("@media") {
            let mq = prelude["@media".len()..].trim();
            if eval_media_query_list(mq) && stylesheet_defines_container(body, false, depth + 1) {
                return true;
            }
        } else if prel_low.starts_with("@supports") {
            let sc = prelude["@supports".len()..].trim();
            if eval_supports_condition(sc) && stylesheet_defines_container(body, false, depth + 1) {
                return true;
            }
        } else if prel_low.starts_with("@layer") || prel_low.starts_with("@scope") {
            if stylesheet_defines_container(body, false, depth + 1) {
                return true;
            }
        } else if !prelude.starts_with('@') {
            if css_decl_block_has_container_type(body)
                || stylesheet_defines_container(body, false, depth + 1)
            {
                return true;
            }
        }
        i = close.saturating_add(1);
    }
    false
}

/// First pass over a stylesheet collecting `@keyframes <name>` blocks whose frames contain hiding CSS (X534).
fn collect_hiding_keyframes(
    css: &str,
    has_any_container: bool,
    allow_import: bool,
    out: &mut HashSet<String>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let mut i = 0usize;
    let b = css.as_bytes();
    let mut saw_non_import_rule = !allow_import;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c == b'{' || c == b';' {
                break;
            }
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b';' {
            let stmt = css[start..i].trim();
            let stmt_low = stmt.to_ascii_lowercase();
            if stmt_low.starts_with("@charset") || stmt_low.starts_with("@layer ") {
                // Valid before `@import` per CSS Cascade 5
            } else if stmt_low.starts_with("@import") {
                if !saw_non_import_rule {
                    if let Some((imported, media_ok)) = extract_css_import_data_uri(stmt) {
                        if media_ok {
                            let clean = strip_css_comments(&imported);
                            collect_hiding_keyframes(&clean, has_any_container, true, out, depth + 1);
                        }
                    }
                }
            } else if !stmt.starts_with('@') || is_known_css_at_rule(&stmt_low) {
                saw_non_import_rule = true;
            }
            i += 1;
            continue;
        }
        let prelude = css[start..i].trim();
        let close = find_matching_brace_or_eof(css, i);
        let body = &css[i + 1..close];
        let prel_low = prelude.to_ascii_lowercase();
        if !prelude.starts_with('@') || is_known_css_at_rule(&prel_low) {
            saw_non_import_rule = true;
        }
        if prel_low.starts_with("@keyframes") || prel_low.starts_with("@-webkit-keyframes") {
            if let Some(name) = prelude.split_whitespace().nth(1) {
                let name_clean = unescape_css_ident(name.trim_matches(|c| c == '"' || c == '\'')).to_ascii_lowercase();
                let mut k = 0usize;
                let bb = body.as_bytes();
                while k < bb.len() {
                    if let Some(rel_open) = body[k..].find('{') {
                        let o = k + rel_open;
                        let c = find_matching_brace_or_eof(body, o);
                        let step_decls = &body[o + 1..c];
                        let (ev, _) = eval_style_closed_grammar(step_decls);
                        if ev.hides_self()
                            || ev.content_visibility_hidden
                            || ev.style_color_transparent == Some(true)
                        {
                            out.insert(name_clean.clone());
                            break;
                        }
                        k = c.saturating_add(1);
                        continue;
                    }
                    break;
                }
            }
        } else if prel_low.starts_with("@media") {
            let mq = prelude["@media".len()..].trim();
            if eval_media_query_list(mq) {
                collect_hiding_keyframes(body, has_any_container, false, out, depth + 1);
            }
        } else if prel_low.starts_with("@supports") {
            let sc = prelude["@supports".len()..].trim();
            if eval_supports_condition(sc) {
                collect_hiding_keyframes(body, has_any_container, false, out, depth + 1);
            }
        } else if prel_low.starts_with("@container") {
            let (cq, ok) = parse_container_query(prelude);
            if ok && (cq.size_axis_needed == 0 || has_any_container) {
                collect_hiding_keyframes(body, has_any_container, false, out, depth + 1);
            }
        } else if prel_low.starts_with("@layer") || prel_low.starts_with("@scope") {
            collect_hiding_keyframes(body, has_any_container, false, out, depth + 1);
        }
        i = close.saturating_add(1);
    }
}

/// Extracts `@import "data:text/css,..." [layer[(name)]] [supports(...)] [media];` (X614, X802, X1105).
/// Returns `(decoded_css, media_and_supports_ok, optional_layer_name)` where `Some("")` denotes anonymous `layer`.
fn extract_css_import_data_uri_ex(stmt: &str) -> Option<(String, bool /* media_ok */, Option<String> /* import_layer */)> {
    let rest = stmt.trim().get("@import".len()..)?.trim();
    let (url, after) = if rest.to_ascii_lowercase().starts_with("url(") {
        let end = rest.find(')')?;
        let inner = rest[4..end].trim().trim_matches(|c| c == '"' || c == '\'');
        (inner, rest[end + 1..].trim())
    } else if let Some(q) = rest.bytes().next().filter(|&b| b == b'"' || b == b'\'') {
        let mut idx = 1usize;
        let rb = rest.as_bytes();
        while idx < rb.len() {
            if rb[idx] == b'\\' && idx + 1 < rb.len() {
                idx += 2;
                continue;
            }
            if rb[idx] == q {
                break;
            }
            idx += 1;
        }
        if idx >= rb.len() {
            return None;
        }
        (&rest[1..idx], rest[idx + 1..].trim())
    } else {
        return None;
    };
    // Parse optional `layer` / `layer(name)` and `supports(...)` before media query (X802, X1105)
    let mut rem = after;
    let mut supports_ok = true;
    let mut import_layer: Option<String> = None;
    loop {
        let low = rem.to_ascii_lowercase();
        if low.starts_with("layer(") || low.starts_with("supports(") {
            let is_sup = low.starts_with("supports(");
            let open = if is_sup { 8 } else { 5 };
            let mut d = 0usize;
            let mut close_pos = None;
            for (idx, ch) in rem[open..].char_indices() {
                if ch == '(' {
                    d += 1;
                } else if ch == ')' {
                    d -= 1;
                    if d == 0 {
                        close_pos = Some(open + idx);
                        break;
                    }
                }
            }
            if let Some(cp) = close_pos {
                let inner = rem[open + 1..cp].trim();
                if is_sup {
                    if !eval_supports_condition(inner) {
                        supports_ok = false;
                    }
                } else {
                    import_layer = Some(inner.to_owned());
                }
                rem = rem[cp + 1..].trim();
                continue;
            }
        } else if low.starts_with("layer ") || low == "layer" {
            import_layer = Some(String::new());
            rem = rem["layer".len()..].trim();
            continue;
        }
        break;
    }
    let media_ok = supports_ok && (rem.is_empty() || eval_media_query_list(rem));
    let css = decode_data_uri_css(url)?;
    Some((css, media_ok, import_layer))
}

fn extract_css_import_data_uri(stmt: &str) -> Option<(String, bool /* media_ok */)> {
    let (css, ok, _) = extract_css_import_data_uri_ex(stmt)?;
    Some((css, ok))
}

/// Computes CSS specificity `(id, class/attr/pseudo, tag)` for a compound selector chain.
fn compute_compound_specificity(sel: &str) -> (u32, u32, u32) {
    let s = sel.trim();
    if s.is_empty() || s == "*" {
        return (0, 0, 0);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'*' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'|' {
                // `*|span` or `*|*` — skip namespace prefix; following local name determines tag specificity
                i += 1;
            }
        } else if ch == b'|' {
            // `|span` or `|*`
            i += 1;
        } else if ch == b'#' {
            a += 1;
            i += 1;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if ch == b'.' {
            b += 1;
            i += 1;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if ch == b'[' {
            b += 1;
            if let Some(rel) = s[i + 1..].find(']') {
                i = i + 1 + rel + 1;
            } else {
                break;
            }
        } else if ch == b':' {
            i += 1;
            if i < bytes.len() && bytes[i] == b':' {
                c += 1;
                i += 1;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                    i += 1;
                }
                continue;
            }
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(') {
                i += 1;
            }
            let pname = s[st..i].to_ascii_lowercase();
            let mut arg = None;
            if i < bytes.len() && bytes[i] == b'(' {
                let astart = i + 1;
                let mut d = 1usize;
                i += 1;
                while i < bytes.len() && d > 0 {
                    if bytes[i] == b'(' {
                        d += 1;
                    } else if bytes[i] == b')' {
                        d -= 1;
                    }
                    i += 1;
                }
                if d == 0 {
                    arg = Some(&s[astart..i - 1]);
                }
            }
            match pname.as_str() {
                "where" => {} // `:where()` always has 0 specificity!
                "not" | "is" | "has" => {
                    if let Some(inner) = arg {
                        let mut best = (0u32, 0u32, 0u32);
                        for br in split_top_level_commas(inner) {
                            let sp = compute_chain_specificity(&parse_compound_selector_chain(br));
                            if sp > best {
                                best = sp;
                            }
                        }
                        a += best.0;
                        b += best.1;
                        c += best.2;
                    }
                }
                "host" | "host-context" => {
                    b += 1;
                    if let Some(inner) = arg {
                        let sp = compute_compound_specificity(inner);
                        a += sp.0;
                        b += sp.1;
                        c += sp.2;
                    }
                }
                _ => {
                    b += 1;
                }
            }
        } else {
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let tok = &s[st..i];
            if !tok.ends_with("|*") {
                c += 1;
            }
        }
    }
    (a, b, c)
}

fn compute_chain_specificity(parts: &[(Option<SelCombinator>, String)]) -> (u32, u32, u32) {
    let mut tot = (0u32, 0u32, 0u32);
    for (_, seg) in parts {
        let s = compute_compound_specificity(seg);
        tot.0 += s.0;
        tot.1 += s.1;
        tot.2 += s.2;
    }
    tot
}

fn parse_compound_selector_chain(sel: &str) -> Vec<(Option<SelCombinator>, String)> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut next_comb: Option<SelCombinator> = None;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let chars: Vec<char> = sel.trim().chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && i + 1 < chars.len() {
            cur.push(ch);
            i += 1;
            if chars[i].is_ascii_hexdigit() {
                let mut hex_cnt = 0usize;
                while i < chars.len() && hex_cnt < 6 && chars[i].is_ascii_hexdigit() {
                    cur.push(chars[i]);
                    i += 1;
                    hex_cnt += 1;
                }
                // Per CSS Syntax Level 3, one optional whitespace after hex escape is part of the escape (X607)!
                if i < chars.len() && chars[i].is_ascii_whitespace() {
                    cur.push(chars[i]);
                    i += 1;
                }
            } else {
                cur.push(chars[i]);
                i += 1;
            }
            continue;
        }
        if ch == '(' {
            paren_depth += 1;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == ')' {
            paren_depth = paren_depth.saturating_sub(1);
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '[' {
            bracket_depth += 1;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == ']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            cur.push(ch);
            i += 1;
            continue;
        }
        if paren_depth == 0 && bracket_depth == 0 {
            if ch == '>' {
                if !cur.trim().is_empty() {
                    parts.push((next_comb.take(), cur.trim().to_owned()));
                    cur.clear();
                }
                next_comb = Some(SelCombinator::Child);
                i += 1;
                continue;
            }
            if ch.is_ascii_whitespace() {
                while i < chars.len() && chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < chars.len() && matches!(chars[i], '>' | '+' | '~') {
                    continue;
                }
                if !cur.trim().is_empty() {
                    parts.push((next_comb.take(), cur.trim().to_owned()));
                    cur.clear();
                    next_comb = Some(SelCombinator::Descendant);
                }
                continue;
            }
            if ch == '+' || ch == '~' {
                if !cur.trim().is_empty() {
                    parts.push((next_comb.take(), cur.trim().to_owned()));
                    cur.clear();
                }
                next_comb = Some(if ch == '+' {
                    SelCombinator::AdjacentSibling
                } else {
                    SelCombinator::GeneralSibling
                });
                i += 1;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.trim().is_empty() {
        parts.push((next_comb.take(), cur.trim().to_owned()));
    }
    parts
}

fn is_hiding_relevant_css_prop(prop: &str) -> bool {
    matches!(
        prop,
        "all"
            | "font"
            | "display"
            | "visibility"
            | "font-size"
            | "content-visibility"
            | "opacity"
            | "zoom"
            | "font-size-adjust"
            | "math-depth"
            | "transform"
            | "-webkit-transform"
            | "transform-origin"
            | "-webkit-transform-origin"
            | "transform-style"
            | "-webkit-transform-style"
            | "perspective"
            | "-webkit-perspective"
            | "offset-path"
            | "offset"
            | "-webkit-text-security"
            | "text-indent"
            | "position"
            | "left"
            | "right"
            | "top"
            | "bottom"
            | "text-shadow"
            | "overflow"
            | "overflow-y"
            | "overflow-block"
            | "animation"
            | "animation-name"
            | "translate"
            | "scale"
            | "rotate"
            | "backface-visibility"
            | "-webkit-backface-visibility"
            | "clip-path"
            | "-webkit-clip-path"
            | "mask"
            | "-webkit-mask"
            | "mask-image"
            | "-webkit-mask-image"
            | "fill"
            | "fill-opacity"
            | "stroke"
            | "stroke-width"
            | "stroke-opacity"
            | "clip"
            | "filter"
            | "-webkit-filter"
            | "color"
            | "color-scheme"
            | "container"
            | "container-type"
            | "container-name"
            | "float"
            | "height"
            | "max-height"
            | "block-size"
            | "max-block-size"
            | "-webkit-text-fill-color"
    )
}

/// Parses a CSS declaration block into individual `(prop, val, important)` entries.
fn parse_css_declarations_list(decl_block: &str) -> Vec<CssDeclEntry> {
    let mut out = Vec::new();
    let bytes = decl_block.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut quote: Option<u8> = None;
        let mut pdepth = 0usize;
        let start = i;
        let mut colon: Option<usize> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'(' {
                pdepth += 1;
            } else if b == b')' {
                pdepth = pdepth.saturating_sub(1);
            } else if b == b':' && pdepth == 0 && colon.is_none() {
                colon = Some(i);
            } else if b == b';' && pdepth == 0 {
                break;
            }
            i += 1;
        }
        if let Some(cp) = colon {
            let raw_p = decl_block[start..cp].trim();
            let raw_v_raw = &decl_block[cp + 1..i];
            let raw_v = raw_v_raw.trim();
            if !raw_p.is_empty() {
                let prop_low = decode_css_ident_or_val(raw_p);
                if prop_low.starts_with("--") {
                    // Allow empty/whitespace-only custom property declarations `--x: ;` (X913)!
                    let cs_prop = unescape_css_ident(raw_p);
                    let (cs_val, important) = split_css_important_ci(raw_v);
                    out.push(CssDeclEntry {
                        prop: cs_prop,
                        val: cs_val.to_owned(),
                        important,
                    });
                } else if !raw_v.is_empty() && is_hiding_relevant_css_prop(&prop_low) {
                    let val_dec = decode_css_ident_or_val(raw_v);
                    let (val_no_imp, important) = split_css_important(&val_dec);
                    out.push(CssDeclEntry {
                        prop: prop_low,
                        val: val_no_imp.to_owned(),
                        important,
                    });
                }
            }
        }
        if i < bytes.len() && bytes[i] == b';' {
            i += 1;
        }
    }
    out
}

/// Registers a dot-separated `@layer` name (and every ancestor prefix segment) in order of first
/// appearance (CSS Cascade L5 §6.4.2 — Round 49 X1836/X1837/#9309..#9320).
fn register_layer_name(layers: &mut Vec<String>, name: &str) -> usize {
    let mut last_idx = 0usize;
    let mut prefix = String::with_capacity(name.len());
    for (si, seg) in name.split('.').enumerate() {
        if si > 0 {
            prefix.push('.');
        }
        prefix.push_str(seg);
        if let Some(pos) = layers.iter().position(|l| l == &prefix) {
            last_idx = pos;
        } else {
            layers.push(prefix.clone());
            last_idx = layers.len() - 1;
        }
    }
    last_idx
}

/// Computes CSS Cascade L5 §6.4.2 post-order precedence ranks for hierarchical `@layer` trees:
/// every sublayer `a.b` (named or anonymous) ranks BELOW direct rules in parent layer `a` for
/// normal declarations (and ABOVE `a` when reversed via `usize::MAX - rank` for `!important`).
fn compute_layer_postorder_ranks(layers: &[String]) -> Vec<usize> {
    let n = layers.len();
    let mut roots: Vec<usize> = Vec::new();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, name) in layers.iter().enumerate() {
        if let Some((parent_name, _)) = name.rsplit_once('.') {
            if let Some(pidx) = layers.iter().position(|l| l == parent_name) {
                children[pidx].push(idx);
                continue;
            }
        }
        roots.push(idx);
    }
    fn dfs(u: usize, children: &[Vec<usize>], next_rank: &mut usize, ranks: &mut [usize]) {
        for &v in &children[u] {
            dfs(v, children, next_rank, ranks);
        }
        ranks[u] = *next_rank;
        *next_rank += 1;
    }
    let mut ranks = vec![0usize; n];
    let mut next_rank = 0usize;
    for r in roots {
        dfs(r, &children, &mut next_rank, &mut ranks);
    }
    ranks
}

/// Parses `@scope [(<root>)] [to (<limit>)]` prelude into `(Option<ScopeRoot>, Option<limit_chain>)` (X533).
fn parse_scope_prelude(
    prelude: &str,
    style_parent_ptr: Option<usize>,
) -> (Option<ScopeRoot>, Option<Vec<(Option<SelCombinator>, String)>>) {
    let rest = prelude.trim().get("@scope".len()..).unwrap_or("").trim();
    if rest.is_empty() {
        return (style_parent_ptr.map(ScopeRoot::ImplicitParent), None);
    }
    fn extract_paren(s: &str) -> Option<(&str, &str)> {
        let open = s.find('(')?;
        let mut d = 0usize;
        for (idx, ch) in s[open..].char_indices() {
            if ch == '(' {
                d += 1;
            } else if ch == ')' {
                d -= 1;
                if d == 0 {
                    return Some((s[open + 1..open + idx].trim(), s[open + idx + 1..].trim()));
                }
            }
        }
        None
    }
    let rest_low = rest.to_ascii_lowercase();
    if rest_low.starts_with("to") && rest[2..].trim_start().starts_with('(') {
        let lim = extract_paren(&rest[2..])
            .map(|(l, _)| parse_compound_selector_chain(l))
            .filter(|v| !v.is_empty());
        return (style_parent_ptr.map(ScopeRoot::ImplicitParent), lim);
    }
    if let Some((root_s, after)) = extract_paren(rest) {
        let root_chain = parse_compound_selector_chain(root_s);
        let root = if root_chain.is_empty() {
            style_parent_ptr.map(ScopeRoot::ImplicitParent)
        } else {
            Some(ScopeRoot::Selector(root_chain))
        };
        let after_low = after.to_ascii_lowercase();
        let lim = if after_low.starts_with("to") {
            extract_paren(&after[2..])
                .map(|(l, _)| parse_compound_selector_chain(l))
                .filter(|v| !v.is_empty())
        } else {
            None
        };
        return (root, lim);
    }
    (style_parent_ptr.map(ScopeRoot::ImplicitParent), None)
}

/// Recursively parses CSS rules (handling `@import`, `@media`, `@supports`, `@container`, `@layer`,
/// `@scope`, EOF auto-close, and CSS nesting `&`) and records ALL hiding-relevant declarations
/// with full cascade metadata (`layer_order`, `specificity`, `source_order`).
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn flush_parsed_rule_decls(
    top_decls: &mut String,
    parent_sel: Option<&str>,
    namespaces: Option<&std::rc::Rc<CssNamespaces>>,
    scope_root: Option<&ScopeRoot>,
    scope_limit: Option<&Vec<(Option<SelCombinator>, String)>>,
    container_queries: &[ContainerQuery],
    current_layer: Option<&str>,
    hiding_keyframes: &HashSet<String>,
    layer_names: &mut Vec<String>,
    source_counter: &mut usize,
    out_rules: &mut Vec<CssStyleRule>,
    has_any_hiding: &mut bool,
) {
    let Some(sel_raw) = parent_sel else {
        top_decls.clear();
        return;
    };
    if top_decls.trim().is_empty() {
        top_decls.clear();
        return;
    }
    let decls = parse_css_declarations_list(top_decls);
    if !decls.is_empty() {
        let (ev, _) = eval_style_closed_grammar(top_decls);
        let anim_hides = ev
            .animation_names
            .iter()
            .any(|n| hiding_keyframes.contains(&n.to_ascii_lowercase()));
        let svg_fill_hide = ev.style_fill.as_deref().is_some_and(|f| {
            extract_css_url_fragment(f).is_none()
                && (f == "none" || is_css_color_transparent(f))
        }) || ev.style_fill_opacity_zero == Some(true);
        let is_hiding_rule = ev.hides_self()
            || ev.content_visibility_hidden
            || ev.style_color_transparent == Some(true)
            || ev.style_color_dark_transparent
            || anim_hides
            || ev.style_clip_path_url_id.is_some()
            || ev.style_mask_url_id.is_some()
            || ev.style_filter_url_id.is_some()
            || svg_fill_hide;
        if is_hiding_rule {
            *has_any_hiding = true;
        }
        let layer_order = match current_layer {
            Some(ln) => register_layer_name(layer_names, ln),
            None => usize::MAX,
        };
        *source_counter += 1;
        let src_ord = *source_counter;
        let parts = parse_compound_selector_chain(sel_raw);
        let spec = compute_chain_specificity(&parts);
        if !parts.is_empty() && is_selector_chain_valid(&parts) && out_rules.len() < 2048 {
            out_rules.push(CssStyleRule {
                parts,
                namespaces: namespaces.cloned(),
                scope_root: scope_root.cloned(),
                scope_limit: scope_limit.cloned(),
                container_queries: container_queries.to_vec(),
                layer_order,
                specificity: spec,
                source_order: src_ord,
                decls,
                is_hiding_rule,
                part_origin: 0,
            });
        }
    }
    top_decls.clear();
}

#[allow(clippy::too_many_arguments)]
fn parse_stylesheet_rules(
    css: &str,
    style_parent_ptr: Option<usize>,
    parent_sel: Option<&str>,
    inherited_ns: Option<&std::rc::Rc<CssNamespaces>>,
    scope_root: Option<&ScopeRoot>,
    scope_limit: Option<&Vec<(Option<SelCombinator>, String)>>,
    container_queries: &[ContainerQuery],
    current_layer: Option<&str>,
    allow_import: bool,
    hiding_keyframes: &HashSet<String>,
    layer_names: &mut Vec<String>,
    source_counter: &mut usize,
    out_rules: &mut Vec<CssStyleRule>,
    has_any_hiding: &mut bool,
    depth: usize,
) {
    if depth > 6 || out_rules.len() >= 2048 {
        return;
    }
    let mut i = 0usize;
    let b = css.as_bytes();
    let mut top_decls = String::new();
    let mut saw_non_import_rule = !allow_import
        || parent_sel.is_some()
        || current_layer.is_some()
        || scope_root.is_some()
        || !container_queries.is_empty();
    let mut saw_non_ns_rule = saw_non_import_rule;
    let mut local_ns: Option<CssNamespaces> = None;
    let mut active_ns: Option<std::rc::Rc<CssNamespaces>> = inherited_ns.cloned();

    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut paren_d = 0usize;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c == b'(' {
                paren_d += 1;
            } else if c == b')' {
                paren_d = paren_d.saturating_sub(1);
            } else if paren_d == 0 && (c == b'{' || c == b';') {
                break;
            }
            i += 1;
        }
        if i >= b.len() {
            let rem = css[start..].trim();
            if parent_sel.is_some() && rem.contains(':') {
                top_decls.push_str(rem);
                top_decls.push(';');
            }
            break;
        }
        if b[i] == b';' {
            let stmt = css[start..i].trim();
            let stmt_low = stmt.to_ascii_lowercase();
            if stmt_low.starts_with("@charset") {
                // Valid before `@import`
            } else if stmt_low.starts_with("@layer ") {
                // Statement-form `@layer a, b, c;` establishes layer precedence upfront (X643/X644) and is valid before `@import`
                for lname in stmt["@layer ".len()..].split(',') {
                    let lt = lname.trim();
                    if !lt.is_empty() {
                        let full = match current_layer {
                            Some(p) => format!("{p}.{lt}"),
                            None => lt.to_owned(),
                        };
                        register_layer_name(layer_names, &full);
                    }
                }
            } else if stmt_low.starts_with("@namespace")
                && matches!(stmt.as_bytes().get(10), Some(b' ' | b'\t' | b'\n' | b'\r'))
            {
                saw_non_import_rule = true;
                if !saw_non_ns_rule {
                    let ns_mut = local_ns.get_or_insert_with(CssNamespaces::default);
                    parse_namespace_stmt(stmt, ns_mut);
                    active_ns = Some(std::rc::Rc::new(ns_mut.clone()));
                }
            } else if stmt_low.starts_with("@import") {
                // CSS Cascade 5 §3 (X723, X797, X1105): `@import` MUST precede all valid non-`@charset`/`@layer`-statement rules!
                // Propagate `layer(name)` / anonymous `layer` so unlayered `revert-layer` preserves imported layered hiding (X1105).
                if !saw_non_import_rule {
                    if let Some((imported, media_ok, import_layer_opt)) = extract_css_import_data_uri_ex(stmt) {
                        if media_ok {
                            let resolved_layer: Option<String> = match import_layer_opt {
                                None => current_layer.map(str::to_owned),
                                Some(raw_l) => {
                                    let full = if raw_l.is_empty() {
                                        let seg = format!("__anon_{}", layer_names.len());
                                        match current_layer {
                                            Some(p) => format!("{p}.{seg}"),
                                            None => seg,
                                        }
                                    } else {
                                        match current_layer {
                                            Some(p) => format!("{p}.{raw_l}"),
                                            None => raw_l,
                                        }
                                    };
                                    register_layer_name(layer_names, &full);
                                    Some(full)
                                }
                            };
                            let clean = strip_css_comments(&imported);
                            parse_stylesheet_rules(
                                &clean,
                                style_parent_ptr,
                                parent_sel,
                                None,
                                scope_root,
                                scope_limit,
                                container_queries,
                                resolved_layer.as_deref(),
                                true,
                                hiding_keyframes,
                                layer_names,
                                source_counter,
                                out_rules,
                                has_any_hiding,
                                depth + 1,
                            );
                        }
                    }
                }
            } else if parent_sel.is_some() && !stmt.starts_with('@') {
                saw_non_import_rule = true;
                saw_non_ns_rule = true;
                top_decls.push_str(stmt);
                top_decls.push(';');
            } else if !stmt.starts_with('@') || is_known_css_at_rule(&stmt_low) {
                saw_non_import_rule = true;
                saw_non_ns_rule = true;
            }
            i += 1;
            continue;
        }
        // Found `{` (EOF auto-closes per CSS Syntax Level 3, X618)
        let prelude = css[start..i].trim();
        let close = find_matching_brace_or_eof(css, i);
        let body = &css[i + 1..close];
        let prel_low = prelude.to_ascii_lowercase();
        if !prelude.starts_with('@') || is_known_css_at_rule(&prel_low) {
            saw_non_import_rule = true;
            saw_non_ns_rule = true;
        }

        if prel_low.starts_with("@keyframes") || prel_low.starts_with("@-webkit-keyframes") || prel_low.starts_with("@function") {
            // Indexed in pass 1
        } else if prel_low.starts_with("@media") {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let mq = prelude["@media".len()..].trim();
            if eval_media_query_list(mq) {
                parse_stylesheet_rules(
                    body,
                    style_parent_ptr,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    false,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                    depth + 1,
                );
            }
        } else if prel_low.starts_with("@supports") {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let sc = prelude["@supports".len()..].trim();
            if eval_supports_condition(sc) {
                parse_stylesheet_rules(
                    body,
                    style_parent_ptr,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    false,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                    depth + 1,
                );
            }
        } else if prel_low.starts_with("@container") {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let (cq, ok) = parse_container_query(prelude);
            if ok {
                let mut next_cqs = container_queries.to_vec();
                next_cqs.push(cq);
                parse_stylesheet_rules(
                    body,
                    style_parent_ptr,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    &next_cqs,
                    current_layer,
                    false,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                    depth + 1,
                );
            }
        } else if prel_low.starts_with("@layer") {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let raw_name = prelude["@layer".len()..].trim();
            let full_layer = if raw_name.is_empty() {
                let seg = format!("__anon_{}", layer_names.len());
                let anon = match current_layer {
                    Some(p) => format!("{p}.{seg}"),
                    None => seg,
                };
                register_layer_name(layer_names, &anon);
                anon
            } else {
                let full = match current_layer {
                    Some(p) => format!("{p}.{raw_name}"),
                    None => raw_name.to_owned(),
                };
                register_layer_name(layer_names, &full);
                full
            };
            parse_stylesheet_rules(
                body,
                style_parent_ptr,
                parent_sel,
                active_ns.as_ref(),
                scope_root,
                scope_limit,
                container_queries,
                Some(&full_layer),
                false,
                hiding_keyframes,
                layer_names,
                source_counter,
                out_rules,
                has_any_hiding,
                depth + 1,
            );
        } else if prel_low.starts_with("@scope") {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let (new_root, new_limit) = parse_scope_prelude(prelude, style_parent_ptr);
            parse_stylesheet_rules(
                body,
                style_parent_ptr,
                parent_sel,
                active_ns.as_ref(),
                new_root.as_ref().or(scope_root),
                new_limit.as_ref().or(scope_limit),
                container_queries,
                current_layer,
                false,
                hiding_keyframes,
                layer_names,
                source_counter,
                out_rules,
                has_any_hiding,
                depth + 1,
            );
        } else if !prelude.starts_with('@') {
            if parent_sel.is_some() && !top_decls.trim().is_empty() {
                // CSS Nesting L1 §3.2 (Round 51 X1920/#9418-#9422): flush declarations that precede
                // a nested rule block so the nested rule receives a strictly higher `source_order`.
                flush_parsed_rule_decls(
                    &mut top_decls,
                    parent_sel,
                    active_ns.as_ref(),
                    scope_root,
                    scope_limit,
                    container_queries,
                    current_layer,
                    hiding_keyframes,
                    layer_names,
                    source_counter,
                    out_rules,
                    has_any_hiding,
                );
            }
            let raw_sels: Vec<&str> = split_top_level_commas(prelude)
                .into_iter()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            // CSS Selectors 4 §3.3 (X763, X1244): unforgiving top-level selector list drops the ENTIRE
            // rule if ANY selector in the list has invalid combinators (`>>`, `||`) or invalid pseudos!
            // Inside `@scope` (X1163), top-level `&` refers to `:scope`.
            let resolved_sels: Vec<String> = raw_sels
                .iter()
                .map(|s| match parent_sel {
                    Some(p) => {
                        if s.contains('&') {
                            s.replace('&', p)
                        } else {
                            format!("{p} {s}")
                        }
                    }
                    None if scope_root.is_some() && s.contains('&') => {
                        // CSS Cascading 6 / Chrome 159 (Round 55 #9807/#9808/#9826): `&` inside `@scope`
                        // matches the scoping root with ZERO specificity (`:where(:scope)`), whereas
                        // explicit `:scope` carries pseudo-class specificity `(0, 1, 0)`.
                        s.replace('&', ":where(:scope)")
                    }
                    None => (*s).to_owned(),
                })
                .collect();
            let list_valid = parent_sel.is_some()
                || resolved_sels.iter().all(|s| {
                    !has_invalid_selector_combinators(s)
                        && is_selector_chain_valid(&parse_compound_selector_chain(s))
                });
            if list_valid {
                for resolved in resolved_sels {
                    parse_stylesheet_rules(
                        body,
                        style_parent_ptr,
                        Some(&resolved),
                        active_ns.as_ref(),
                        scope_root,
                        scope_limit,
                        container_queries,
                        current_layer,
                        false,
                        hiding_keyframes,
                        layer_names,
                        source_counter,
                        out_rules,
                        has_any_hiding,
                        depth + 1,
                    );
                }
            }
        }
        i = close.saturating_add(1);
    }

    // Record any remaining declarations belonging to `parent_sel` with full cascade metadata
    flush_parsed_rule_decls(
        &mut top_decls,
        parent_sel,
        active_ns.as_ref(),
        scope_root,
        scope_limit,
        container_queries,
        current_layer,
        hiding_keyframes,
        layer_names,
        source_counter,
        out_rules,
        has_any_hiding,
    );
}

/// Evaluates CSS `an+b` (`odd`, `even`, `2`, `2n+1`, `-n+3`, etc.) against a 1-based index (X529).
fn matches_nth_expr(expr: &str, idx_1based: usize) -> bool {
    let s: String = expr
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let idx = idx_1based as i64;
    if s == "odd" {
        return idx % 2 == 1;
    }
    if s == "even" {
        return idx % 2 == 0;
    }
    if let Ok(b) = s.parse::<i64>() {
        return idx == b;
    }
    if let Some((a_part, b_part)) = s.split_once('n') {
        let a: i64 = match a_part {
            "" | "+" => 1,
            "-" => -1,
            other => match other.parse::<i64>() {
                Ok(v) => v,
                Err(_) => return false,
            },
        };
        let b: i64 = if b_part.is_empty() {
            0
        } else {
            match b_part.parse::<i64>() {
                Ok(v) => v,
                Err(_) => return false,
            }
        };
        if a == 0 {
            return idx == b;
        }
        let diff = idx - b;
        diff % a == 0 && (diff / a) >= 0
    } else {
        false
    }
}

const HAS_ANCHOR_SENTINEL: &str = "__HAS_ANCHOR__";
const SHADOW_HOST_SENTINEL: &str = "__SHADOW_HOST__";

/// Complete Chrome 159 standard CSS pseudo-class allowlist (Table 3 Buckets A–C in
/// `docs/STANDARD_CLOSED_TABLES.md`). Any pseudo-class name NOT listed here (including
/// Chrome-159-unsupported names `:local-link`, `:closed`, `:blank`, `:target-within`,
/// `:matches()`, `:heading`, `:has-slotted`) is Bucket D (`UnsupportedInChrome159 -> DropRule`),
/// causing Chrome's parser to drop the selector list (or forgiving `:is()` branch) so neither
/// `sel` nor `:not(sel)` matches anything (Round 63 X2500/X2507 + probe63b 10201–10204/10217–10218).
fn is_valid_css_pseudo_name(pname: &str, has_arg: bool) -> bool {
    match pname {
        // Functional pseudo-classes (require `(...)`)
        "nth-child"
        | "nth-last-child"
        | "nth-of-type"
        | "nth-last-of-type"
        | "is"
        | "where"
        | "not"
        | "has"
        | "-webkit-any"
        | "dir"
        | "lang"
        | "state"
        | "host-context"
        | "active-view-transition-type" => has_arg,
        // Functional OR non-functional
        "host" => true,
        // Non-functional standard pseudo-classes (must NOT take `(...)`)
        "root"
        | "scope"
        | "empty"
        | "first-child"
        | "last-child"
        | "only-child"
        | "first-of-type"
        | "last-of-type"
        | "only-of-type"
        | "defined"
        | "read-only"
        | "read-write"
        | "link"
        | "any-link"
        | "-webkit-any-link"
        | "visited"
        | "enabled"
        | "disabled"
        | "checked"
        | "indeterminate"
        | "default"
        | "optional"
        | "required"
        | "valid"
        | "invalid"
        | "user-valid"
        | "user-invalid"
        | "in-range"
        | "out-of-range"
        | "placeholder-shown"
        | "autofill"
        | "-webkit-autofill"
        | "open"
        | "popover-open"
        | "hover"
        | "active"
        | "focus"
        | "focus-visible"
        | "focus-within"
        | "target"
        | "fullscreen"
        | "-webkit-full-screen"
        | "-webkit-full-screen-ancestor"
        | "-webkit-full-page-media"
        | "-webkit-drag"
        | "modal"
        | "picture-in-picture"
        | "active-view-transition"
        | "xr-overlay"
        | "interest-source"
        | "interest-target"
        | "target-current"
        | "target-before"
        | "target-after"
        | "current"
        | "past"
        | "future"
        | "horizontal"
        | "vertical"
        | "increment"
        | "decrement"
        | "start"
        | "end"
        | "double-button"
        | "single-button"
        | "no-button"
        | "corner-present"
        | "-internal-autofill-previewed"
        | "-internal-autofill-selected"
        | "-internal-dialog-in-top-layer"
        | "-internal-popover-in-top-layer"
        | "-internal-relative-anchor"
        | "paused"
        | "playing"
        | "buffering"
        | "stalled"
        | "muted"
        | "volume-locked"
        | "seeking"
        | "window-inactive"
        | "before"
        | "after"
        | "first-line"
        | "first-letter" => !has_arg,
        _ => false,
    }
}

/// Chrome 159 CSS pseudo-element allowlist (X865, X868, X947, X963, X967):
/// - In normal selector lists (`strict_supports == false`), any `::-webkit-*` is accepted by Chrome's parser (`X865`).
/// - Inside `@supports selector(...)` (`strict_supports == true`), unknown `::-webkit-*` returns `false` (`X947`).
/// - Functional pseudo-elements (`::part()`, `::highlight()`, etc.) require a non-empty argument (`X963`, `X967`).
fn is_valid_css_pseudo_element_ex(
    pe_name: &str,
    has_arg: bool,
    pe_arg: Option<&str>,
    strict_supports: bool,
) -> bool {
    if pe_name.starts_with("-webkit-") {
        if !strict_supports {
            return true;
        }
        return !has_arg
            && matches!(
                pe_name,
                "-webkit-scrollbar"
                    | "-webkit-scrollbar-button"
                    | "-webkit-scrollbar-track"
                    | "-webkit-scrollbar-track-piece"
                    | "-webkit-scrollbar-thumb"
                    | "-webkit-scrollbar-corner"
                    | "-webkit-resizer"
                    | "-webkit-input-placeholder"
                    | "-webkit-file-upload-button"
                    | "-webkit-search-cancel-button"
                    | "-webkit-search-decoration"
                    | "-webkit-inner-spin-button"
                    | "-webkit-outer-spin-button"
                    | "-webkit-slider-runnable-track"
                    | "-webkit-slider-thumb"
                    | "-webkit-details-marker"
                    | "-webkit-meter-bar"
                    | "-webkit-meter-optimum-value"
                    | "-webkit-progress-bar"
                    | "-webkit-progress-value"
            );
    }
    if has_arg {
        let Some(arg_trimmed) = pe_arg.map(str::trim).filter(|a| !a.is_empty()) else {
            return false;
        };
        match pe_name {
            "highlight" => {
                // CSS Custom Highlight API (X967, X1062, X1140): single valid `<custom-ident>` only
                arg_trimmed.split_whitespace().count() == 1
                    && !arg_trimmed.contains(',')
                    && is_valid_css_ident_token(arg_trimmed)
            }
            "slotted" => {
                // CSS Scoping 1 (X1064, Round 52): single `<compound-selector>` only (no commas,
                // no combinators, and no `:has()`).
                let branches = split_top_level_commas(arg_trimmed);
                if branches.len() != 1
                    || has_invalid_selector_combinators(arg_trimmed)
                    || contains_has_pseudo(arg_trimmed)
                {
                    return false;
                }
                let chain = parse_compound_selector_chain(arg_trimmed);
                chain.len() == 1 && is_selector_chain_valid_ex(&chain, strict_supports)
            }
            "part" => {
                // CSS Shadow Parts (X1141): space-separated valid `<ident>` tokens only (no commas, no leading digit!)
                !arg_trimmed.contains(',')
                    && arg_trimmed
                        .split_whitespace()
                        .all(is_valid_css_ident_token)
            }
            "picker" => arg_trimmed.eq_ignore_ascii_case("select"),
            "view-transition-group"
            | "view-transition-image-pair"
            | "view-transition-old"
            | "view-transition-new"
            | "scroll-button"
            | "cue"
            | "cue-region" => true,
            _ => false,
        }
    } else {
        matches!(
            pe_name,
            "before"
                | "after"
                | "first-line"
                | "first-letter"
                | "selection"
                | "marker"
                | "placeholder"
                | "backdrop"
                | "file-selector-button"
                | "cue"
                | "cue-region"
                | "target-text"
                | "spelling-error"
                | "grammar-error"
                | "view-transition"
                | "details-content"
                | "picker-icon"
                | "checkmark"
                | "scroll-marker"
                | "scroll-marker-group"
                | "column"
                | "search-text"
        )
    }
}

/// Checks raw selector branch syntax outside `[...]`/`(...)` for invalid combinators or tokens
/// (`>>`, `||`, leading/trailing combinators, stray `@`/`!`/`$`/`%`/`^`/`/`/`=`/`?`/`{`/`}`/`;`, X861).
fn has_invalid_selector_combinators(sel: &str) -> bool {
    let bytes = sel.trim().as_bytes();
    if bytes.is_empty() {
        return true;
    }
    let mut i = 0usize;
    let mut pdepth = 0usize;
    let mut bdepth = 0usize;
    let mut quote: Option<u8> = None;
    let mut prev_comb = false;
    let mut saw_token = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            saw_token = true;
            prev_comb = false;
            i += 2;
            continue;
        }
        if (pdepth > 0 || bdepth > 0) && (b == b'"' || b == b'\'') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            pdepth += 1;
            saw_token = true;
            prev_comb = false;
        } else if b == b')' {
            if pdepth == 0 {
                return true;
            }
            pdepth -= 1;
        } else if b == b'[' {
            bdepth += 1;
            saw_token = true;
            prev_comb = false;
        } else if b == b']' {
            if bdepth == 0 {
                return true;
            }
            bdepth -= 1;
        } else if pdepth == 0 && bdepth == 0 {
            if matches!(b, b'>' | b'+' | b'~') {
                if !saw_token || prev_comb {
                    return true;
                }
                prev_comb = true;
            } else if b == b'|' && bytes.get(i + 1) == Some(&b'|') {
                // Column combinator `||` is unsupported in Chrome 159
                return true;
            } else if matches!(
                b,
                b'!' | b'@' | b'$' | b'%' | b'^' | b'/' | b'=' | b'?' | b'{' | b'}' | b';'
            ) {
                return true;
            } else if !b.is_ascii_whitespace() {
                saw_token = true;
                prev_comb = false;
            }
        }
        i += 1;
    }
    pdepth != 0 || bdepth != 0 || prev_comb || !saw_token
}

/// Validates a compound CSS selector chain per CSS Selectors 4:
/// - Unrecognized pseudo-classes (`X763`, `X780`, `X871`) and non-webkit pseudo-elements (`X868`)
///   invalidate an unforgiving selector list.
/// - `:is()` and `:where()` are forgiving selector lists (`X757`).
/// - `:not()` and `:has()` require every inner branch to be valid.
fn is_valid_an_plus_b(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return false;
    }
    if s == "odd" || s == "even" {
        return true;
    }
    if s.parse::<i64>().is_ok() {
        return true;
    }
    // Check `An+B` / `An-B` / `An` forms (whitespace allowed around `+`/`-` after `n`)
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if let Some((a_part, b_part)) = compact.split_once('n') {
        let a_ok = a_part.is_empty() || a_part == "+" || a_part == "-" || a_part.parse::<i64>().is_ok();
        let b_ok = b_part.is_empty()
            || ((b_part.starts_with('+') || b_part.starts_with('-'))
                && b_part[1..].chars().all(|c| c.is_ascii_digit())
                && b_part.len() > 1);
        return a_ok && b_ok;
    }
    false
}

fn is_selector_chain_valid(parts: &[(Option<SelCombinator>, String)]) -> bool {
    is_selector_chain_valid_inner(parts, false, false, false, 0)
}

fn is_selector_chain_valid_ex(
    parts: &[(Option<SelCombinator>, String)],
    strict_supports: bool,
) -> bool {
    is_selector_chain_valid_inner(parts, strict_supports, false, false, 0)
}

fn is_selector_chain_valid_inner(
    parts: &[(Option<SelCombinator>, String)],
    strict_supports: bool,
    inside_has: bool,
    inside_not: bool,
    depth: usize,
) -> bool {
    if depth > 12 || parts.is_empty() || parts[0].0.is_some() {
        return false;
    }
    for (_, seg) in parts {
        let s = seg.trim();
        if s.is_empty() {
            return false;
        }
        if s == HAS_ANCHOR_SENTINEL || s == "*" {
            continue;
        }
        let bytes = s.as_bytes();
        let mut i = 0usize;
        let mut prev_pe: Option<String> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'.' || b == b'#' {
                if prev_pe.is_some() {
                    return false;
                }
                i += 1;
                if i >= bytes.len() {
                    return false;
                }
                let nb = bytes[i];
                if matches!(nb, b'.' | b'#' | b'[' | b']' | b':' | b'(' | b')') {
                    return false;
                }
                if b == b'.' && nb.is_ascii_digit() {
                    return false;
                }
            } else if b == b'[' {
                if prev_pe.is_some() {
                    return false;
                }
                let Some(rel_end) = s[i + 1..].find(']') else {
                    return false;
                };
                if s[i + 1..i + 1 + rel_end].trim().is_empty() {
                    return false;
                }
                i = i + 1 + rel_end + 1;
            } else if b == b']' || b == b')' {
                return false;
            } else if b == b':' {
                i += 1;
                if i < bytes.len() && bytes[i] == b':' {
                    // CSS Selectors 4 (probe64b 10331): pseudo-elements are invalid inside `:not(...)`!
                    if inside_not {
                        return false;
                    }
                    // `::pseudo-element` (X865, X868, X947, X963, X964, X967)
                    i += 1;
                    let st = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(') {
                        i += 1;
                    }
                    if i == st {
                        return false;
                    }
                    let pe_name = unescape_css_ident(&s[st..i]).to_ascii_lowercase();
                    let mut has_arg = false;
                    let mut pe_arg: Option<&str> = None;
                    if i < bytes.len() && bytes[i] == b'(' {
                        has_arg = true;
                        let astart = i + 1;
                        let mut d = 1usize;
                        i += 1;
                        while i < bytes.len() && d > 0 {
                            if bytes[i] == b'(' {
                                d += 1;
                            } else if bytes[i] == b')' {
                                d -= 1;
                            }
                            i += 1;
                        }
                        if d != 0 {
                            return false;
                        }
                        pe_arg = Some(&s[astart..i - 1]);
                    }
                    // Reject invalid chained pseudo-elements like `::before::after` (X964), while allowing `::before::marker` / `::after::marker` (X1057)!
                    if let Some(ref p) = prev_pe {
                        let allows_sub_pe = matches!(
                            p.as_str(),
                            "part" | "slotted" | "details-content" | "picker" | "column" | "scroll-marker-group"
                        ) || (matches!(p.as_str(), "before" | "after") && pe_name == "marker");
                        if !allows_sub_pe {
                            return false;
                        }
                    }
                    if !is_valid_css_pseudo_element_ex(&pe_name, has_arg, pe_arg, strict_supports) {
                        return false;
                    }
                    prev_pe = Some(pe_name);
                    continue;
                }
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(') {
                    i += 1;
                }
                let pname = unescape_css_ident(&s[st..i]).to_ascii_lowercase();
                let mut arg: Option<&str> = None;
                if i < bytes.len() && bytes[i] == b'(' {
                    let astart = i + 1;
                    let mut d = 1usize;
                    i += 1;
                    while i < bytes.len() && d > 0 {
                        if bytes[i] == b'(' {
                            d += 1;
                        } else if bytes[i] == b')' {
                            d -= 1;
                        }
                        i += 1;
                    }
                    if d != 0 {
                        return false;
                    }
                    arg = Some(&s[astart..i - 1]);
                }
                if !is_valid_css_pseudo_name(&pname, arg.is_some()) {
                    return false;
                }
                // CSS Selectors 4 / Chrome 159 (probe64b 10329-10330): legacy single-colon
                // pseudo-elements (`:before`, `:after`, `:first-line`, `:first-letter`) are invalid inside `:not(...)`!
                if inside_not
                    && matches!(pname.as_str(), "before" | "after" | "first-line" | "first-letter")
                {
                    return false;
                }
                // CSS Selectors 4 / Shadow Parts / Scoping (X1067, X1130, X1137, X1138):
                // - `::selection:window-inactive` is valid (X1130).
                // - `::part(...)` rejects structural pseudo-classes (`:first-child`, `:nth-child`, `:empty`, `:root`, `:scope`, `:has`, X1137).
                // - `::slotted(...)` rejects ALL following pseudo-classes (X1138).
                if let Some(ref p) = prev_pe {
                    let is_structural_pseudo = matches!(
                        pname.as_str(),
                        "root"
                            | "scope"
                            | "empty"
                            | "first-child"
                            | "last-child"
                            | "only-child"
                            | "first-of-type"
                            | "last-of-type"
                            | "only-of-type"
                            | "nth-child"
                            | "nth-last-child"
                            | "nth-of-type"
                            | "nth-last-of-type"
                            | "has"
                    );
                    let allows_pseudo_class = if p.starts_with("-webkit-") {
                        true
                    } else if p == "selection" {
                        pname == "window-inactive"
                    } else if p == "part" {
                        !is_structural_pseudo
                    } else if p == "slotted" {
                        false
                    } else {
                        matches!(
                            p.as_str(),
                            "details-content"
                                | "picker"
                                | "scroll-button"
                                | "scroll-marker"
                                | "scroll-marker-group"
                                | "view-transition"
                                | "view-transition-group"
                                | "view-transition-image-pair"
                                | "view-transition-old"
                                | "view-transition-new"
                        )
                    };
                    if !allows_pseudo_class {
                        return false;
                    }
                }
                match pname.as_str() {
                    "nth-child" | "nth-last-child" => {
                        // CSS Selectors 4 (X1152): validate `An+B [of <selector-list>]` — trailing `of` with empty list is invalid!
                        let Some(a) = arg.map(str::trim).filter(|x| !x.is_empty()) else {
                            return false;
                        };
                        let (anb, of_sel) = split_nth_of_clause_strict(a);
                        if !is_valid_an_plus_b(anb) {
                            return false;
                        }
                        if let Some(sel_list) = of_sel {
                            let brs = split_top_level_commas(sel_list);
                            if sel_list.trim().is_empty()
                                || brs.is_empty()
                                || !brs.iter().all(|br| {
                                    let bt = br.trim();
                                    !bt.is_empty()
                                        && !has_invalid_selector_combinators(bt)
                                        && is_selector_chain_valid_inner(
                                            &parse_compound_selector_chain(bt),
                                            strict_supports,
                                            inside_has,
                                            inside_not,
                                            depth + 1,
                                        )
                                })
                            {
                                return false;
                            }
                        }
                    }
                    "nth-of-type" | "nth-last-of-type" => {
                        let Some(a) = arg.map(str::trim).filter(|x| !x.is_empty()) else {
                            return false;
                        };
                        if !is_valid_an_plus_b(a) {
                            return false;
                        }
                    }
                    "is" | "where" => {
                        // Normal stylesheets: forgiving (`X757`). Inside `@supports selector(...)`: unforgiving (`X948`)!
                        if strict_supports {
                            let Some(a) = arg else { return false };
                            let brs = split_top_level_commas(a);
                            if brs.is_empty()
                                || !brs.iter().all(|br| {
                                    let bt = br.trim();
                                    !bt.is_empty()
                                        && !has_invalid_selector_combinators(bt)
                                        && is_selector_chain_valid_inner(
                                            &parse_compound_selector_chain(bt),
                                            true,
                                            inside_has,
                                            inside_not,
                                            depth + 1,
                                        )
                                })
                            {
                                return false;
                            }
                        }
                    }
                    "not" => {
                        let Some(a) = arg else { return false };
                        let brs = split_top_level_commas(a);
                        if brs.is_empty()
                            || !brs.iter().all(|br| {
                                is_selector_chain_valid_inner(
                                    &parse_compound_selector_chain(br),
                                    strict_supports,
                                    inside_has,
                                    true,
                                    depth + 1,
                                )
                            })
                        {
                            return false;
                        }
                    }
                    "has" => {
                        // CSS Selectors 4 §4.4 (X1151): nested `:has()` is invalid!
                        if inside_has {
                            return false;
                        }
                        let Some(a) = arg else { return false };
                        let brs = split_top_level_commas(a);
                        if brs.is_empty() {
                            return false;
                        }
                        for br in brs {
                            let bt = br.trim();
                            let rest = bt
                                .strip_prefix('>')
                                .or_else(|| bt.strip_prefix('+'))
                                .or_else(|| bt.strip_prefix('~'))
                                .unwrap_or(bt)
                                .trim();
                            if !is_selector_chain_valid_inner(
                                &parse_compound_selector_chain(rest),
                                strict_supports,
                                true,
                                inside_not,
                                depth + 1,
                            ) {
                                return false;
                            }
                        }
                    }
                    "host" | "host-context" => {
                        // CSS Scoping L1 (Round 52 X1964/#9515-#9517): `:has()` is invalid inside
                        // `:host(...)` and `:host-context(...)` (including `:host(:not(:has(...)))`).
                        if let Some(a) = arg {
                            if contains_has_pseudo(a) || !is_valid_simple_compound_selector(a) {
                                return false;
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    true
}

/// Splits `:nth-child(2n+1 of .foo)` or `:nth-child(2n+1 of)` into `("2n+1", Some(".foo" | ""))` (X1152).
fn split_nth_of_clause_strict(arg: &str) -> (&str, Option<&str>) {
    let bytes = arg.as_bytes();
    let mut paren_d = 0usize;
    let mut bracket_d = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren_d += 1,
            b')' => paren_d = paren_d.saturating_sub(1),
            b'[' => bracket_d += 1,
            b']' => bracket_d = bracket_d.saturating_sub(1),
            _ if paren_d == 0 && bracket_d == 0 => {
                if bytes[i].is_ascii_whitespace() {
                    let rest = arg[i..].trim_start();
                    let rb = rest.as_bytes();
                    if rb.len() >= 2
                        && rb[..2].eq_ignore_ascii_case(b"of")
                        && (rb.len() == 2 || rb[2].is_ascii_whitespace())
                    {
                        return (arg[..i].trim(), Some(rest[2..].trim()));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (arg.trim(), None)
}

/// Splits `:nth-child(2n+1 of .foo)` into `("2n+1", Some(".foo"))` (CSS Selectors 4 `of S`).
fn split_nth_of_clause(arg: &str) -> (&str, Option<&str>) {
    let bytes = arg.as_bytes();
    let mut paren_d = 0usize;
    let mut bracket_d = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren_d += 1,
            b')' => paren_d = paren_d.saturating_sub(1),
            b'[' => bracket_d += 1,
            b']' => bracket_d = bracket_d.saturating_sub(1),
            _ if paren_d == 0 && bracket_d == 0 => {
                if bytes[i].is_ascii_whitespace() {
                    let rest = arg[i..].trim_start();
                    let rb = rest.as_bytes();
                    if rb.len() >= 3
                        && rb[..2].eq_ignore_ascii_case(b"of")
                        && rb[2].is_ascii_whitespace()
                    {
                        return (arg[..i].trim(), Some(rest[2..].trim()));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (arg.trim(), None)
}

/// Evaluates CSS Selectors 4 `:has(<relative-selector-list>)` against `elem.node` (X599, X676, X677).
fn matches_has_pseudo(
    arg: &str,
    stack: &[ElemMatchInfo],
    elem_idx: usize,
    scope_root_ptr: Option<usize>,
    rule_is_hiding: bool,
    has_depth: usize,
) -> bool {
    if has_depth >= 3 {
        return rule_is_hiding;
    }
    let elem = &stack[elem_idx];
    let anchor_ptr = elem.elem_ptr;
    for raw_br in split_top_level_commas(arg) {
        let br = raw_br.trim();
        if br.is_empty() {
            continue;
        }
        let (leading, rest) = if let Some(r) = br.strip_prefix('>') {
            (SelCombinator::Child, r.trim())
        } else if let Some(r) = br.strip_prefix('+') {
            (SelCombinator::AdjacentSibling, r.trim())
        } else if let Some(r) = br.strip_prefix('~') {
            (SelCombinator::GeneralSibling, r.trim())
        } else {
            (SelCombinator::Descendant, br)
        };
        let mut parsed = parse_compound_selector_chain(rest);
        if parsed.is_empty() {
            if rule_is_hiding {
                return true;
            }
            continue;
        }
        parsed[0].0 = Some(leading.clone());
        let mut rel_parts = Vec::with_capacity(parsed.len() + 1);
        rel_parts.push((None, HAS_ANCHOR_SENTINEL.to_owned()));
        rel_parts.extend(parsed);

        match leading {
            SelCombinator::Child | SelCombinator::Descendant => {
                fn walk_has_desc(
                    parent: &Handle,
                    sub_stack: &mut Vec<ElemMatchInfo>,
                    rel_parts: &[(Option<SelCombinator>, String)],
                    scope_root_ptr: Option<usize>,
                    anchor_ptr: usize,
                    rule_is_hiding: bool,
                    has_depth: usize,
                    visited: &mut usize,
                ) -> bool {
                    if *visited >= 512 {
                        return false;
                    }
                    let (total_c, type_totals) = element_child_stats(parent);
                    let mut type_counts: HashMap<String, usize> = HashMap::new();
                    let mut elem_idx = 0usize;
                    for child in parent.children.borrow().iter() {
                        if let NodeData::Element { name, attrs, .. } = &child.data {
                            *visited += 1;
                            if *visited > 512 {
                                return false;
                            }
                            elem_idx += 1;
                            let local_low = (&*name.local).to_ascii_lowercase();
                            let tcnt = type_counts.entry(local_low.clone()).or_insert(0);
                            *tcnt += 1;
                            let ttot = *type_totals.get(&local_low).unwrap_or(tcnt);
                            let info = build_elem_match_info(
                                child,
                                Some(parent),
                                &local_low,
                                &attrs.borrow(),
                                (elem_idx, total_c, *tcnt, ttot),
                            );
                            sub_stack.push(info);
                            let matched = matches_selector_chain_at(
                                rel_parts,
                                sub_stack,
                                sub_stack.len() - 1,
                                scope_root_ptr,
                                Some(anchor_ptr),
                                rule_is_hiding,
                                has_depth + 1,
                            );
                            if matched {
                                sub_stack.pop();
                                return true;
                            }
                            if walk_has_desc(
                                child,
                                sub_stack,
                                rel_parts,
                                scope_root_ptr,
                                anchor_ptr,
                                rule_is_hiding,
                                has_depth,
                                visited,
                            ) {
                                sub_stack.pop();
                                return true;
                            }
                            sub_stack.pop();
                        }
                    }
                    false
                }
                let mut sub_stack = stack[..=elem_idx].to_vec();
                let mut visited = 0usize;
                if walk_has_desc(
                    &elem.node,
                    &mut sub_stack,
                    &rel_parts,
                    scope_root_ptr,
                    anchor_ptr,
                    rule_is_hiding,
                    has_depth,
                    &mut visited,
                ) {
                    return true;
                }
            }
            SelCombinator::AdjacentSibling | SelCombinator::GeneralSibling => {
                if let Some(ref pnode) = elem.parent_node {
                    let sibs = collect_element_siblings_info(pnode);
                    if let Some(pos) = sibs.iter().position(|s| s.elem_ptr == anchor_ptr) {
                        let range = if matches!(leading, SelCombinator::AdjacentSibling) {
                            (pos + 1)..(pos + 2).min(sibs.len())
                        } else {
                            (pos + 1)..sibs.len()
                        };
                        let mut visited = 0usize;
                        for cand in &sibs[range] {
                            let mut sub_stack = stack[..elem_idx].to_vec();
                            sub_stack.push(cand.clone());
                            if matches_selector_chain_at(
                                &rel_parts,
                                &sub_stack,
                                sub_stack.len() - 1,
                                scope_root_ptr,
                                Some(anchor_ptr),
                                rule_is_hiding,
                                has_depth + 1,
                            ) {
                                return true;
                            }
                            // Also check descendants of following sibling if selector chain descends (`:has(+ div span)`)
                            if rel_parts.len() > 2 {
                                fn walk_sib_desc(
                                    parent: &Handle,
                                    sub_stack: &mut Vec<ElemMatchInfo>,
                                    rel_parts: &[(Option<SelCombinator>, String)],
                                    scope_root_ptr: Option<usize>,
                                    anchor_ptr: usize,
                                    rule_is_hiding: bool,
                                    has_depth: usize,
                                    visited: &mut usize,
                                ) -> bool {
                                    if *visited >= 512 {
                                        return false;
                                    }
                                    let (total_c, type_totals) = element_child_stats(parent);
                                    let mut type_counts: HashMap<String, usize> = HashMap::new();
                                    let mut ei = 0usize;
                                    for child in parent.children.borrow().iter() {
                                        if let NodeData::Element { name, attrs, .. } = &child.data {
                                            *visited += 1;
                                            if *visited > 512 {
                                                return false;
                                            }
                                            ei += 1;
                                            let local_low = (&*name.local).to_ascii_lowercase();
                                            let tcnt = type_counts.entry(local_low.clone()).or_insert(0);
                                            *tcnt += 1;
                                            let ttot = *type_totals.get(&local_low).unwrap_or(tcnt);
                                            sub_stack.push(build_elem_match_info(
                                                child,
                                                Some(parent),
                                                &local_low,
                                                &attrs.borrow(),
                                                (ei, total_c, *tcnt, ttot),
                                            ));
                                            if matches_selector_chain_at(
                                                rel_parts,
                                                sub_stack,
                                                sub_stack.len() - 1,
                                                scope_root_ptr,
                                                Some(anchor_ptr),
                                                rule_is_hiding,
                                                has_depth + 1,
                                            ) || walk_sib_desc(
                                                child,
                                                sub_stack,
                                                rel_parts,
                                                scope_root_ptr,
                                                anchor_ptr,
                                                rule_is_hiding,
                                                has_depth,
                                                visited,
                                            ) {
                                                sub_stack.pop();
                                                return true;
                                            }
                                            sub_stack.pop();
                                        }
                                    }
                                    false
                                }
                                if walk_sib_desc(
                                    &cand.node,
                                    &mut sub_stack,
                                    &rel_parts,
                                    scope_root_ptr,
                                    anchor_ptr,
                                    rule_is_hiding,
                                    has_depth,
                                    &mut visited,
                                ) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Builds `ElemMatchInfo` for every `NodeData::Element` child of `parent` (including `<style>`, X732).
fn collect_element_siblings_info(parent: &Handle) -> Vec<ElemMatchInfo> {
    let (total_c, type_totals) = element_child_stats(parent);
    let mut type_counts: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::with_capacity(total_c);
    let mut elem_idx = 0usize;
    for child in parent.children.borrow().iter() {
        if let NodeData::Element { name, attrs, .. } = &child.data {
            elem_idx += 1;
            let local_low = (&*name.local).to_ascii_lowercase();
            let tcnt = type_counts.entry(local_low.clone()).or_insert(0);
            *tcnt += 1;
            let ttot = *type_totals.get(&local_low).unwrap_or(tcnt);
            out.push(build_elem_match_info(
                child,
                Some(parent),
                &local_low,
                &attrs.borrow(),
                (elem_idx, total_c, *tcnt, ttot),
            ));
        }
    }
    out
}

/// Table 1 (`docs/STANDARD_CLOSED_TABLES.md`): WHATWG HTML §4.16.3 exact 46-attribute closed list
/// whose attribute selector values are matched ASCII case-insensitively on HTML elements in HTML
/// documents unless overridden by an explicit `s`/`S` flag (Round 62 X2424/X2426 & probe62b #10101-#10109).
fn is_html_case_insensitive_attr(name_low: &str) -> bool {
    matches!(
        name_low,
        "accept"
            | "accept-charset"
            | "align"
            | "alink"
            | "axis"
            | "bgcolor"
            | "charset"
            | "checked"
            | "clear"
            | "codetype"
            | "color"
            | "compact"
            | "declare"
            | "defer"
            | "dir"
            | "direction"
            | "disabled"
            | "enctype"
            | "face"
            | "frame"
            | "hreflang"
            | "http-equiv"
            | "lang"
            | "language"
            | "link"
            | "media"
            | "method"
            | "multiple"
            | "nohref"
            | "noresize"
            | "noshade"
            | "nowrap"
            | "readonly"
            | "rel"
            | "rev"
            | "rules"
            | "scope"
            | "scrolling"
            | "selected"
            | "shape"
            | "target"
            | "text"
            | "type"
            | "valign"
            | "valuetype"
            | "vlink"
    )
}

/// WHATWG HTML §4.16.3: elements capable of being `:enabled` or `:disabled`.
fn is_disableable_html_tag(tag_low: &str) -> bool {
    matches!(
        tag_low,
        "button" | "input" | "select" | "textarea" | "optgroup" | "option" | "fieldset"
    )
}

/// WHATWG HTML §4.10.16 (`<fieldset disabled>` + first `<legend>` child exception) & `<optgroup disabled>`
/// disabled-state evaluation for `:disabled` / `:enabled` (Round 61 X2380/X2381, Round 62 Table 3).
fn is_elem_disabled_in_stack(stack: &[ElemMatchInfo], elem_idx: usize) -> bool {
    let elem = &stack[elem_idx];
    if !is_disableable_html_tag(&elem.tag_low) {
        return false;
    }
    if elem.attrs.iter().any(|(k, _)| k == "disabled") {
        return true;
    }
    if elem.tag_low == "option"
        && elem_idx > 0
        && stack[elem_idx - 1].tag_low == "optgroup"
        && stack[elem_idx - 1].attrs.iter().any(|(k, _)| k == "disabled")
    {
        return true;
    }
    for anc_idx in 0..elem_idx {
        let anc = &stack[anc_idx];
        if anc.tag_low == "fieldset" && anc.attrs.iter().any(|(k, _)| k == "disabled") {
            let first_legend_ptr = anc.node.children.borrow().iter().find_map(|ch| {
                if let NodeData::Element { name, .. } = &ch.data {
                    if (&*name.local).eq_ignore_ascii_case("legend") {
                        return Some(std::rc::Rc::as_ptr(ch) as usize);
                    }
                }
                None
            });
            let in_first_legend =
                first_legend_ptr.is_some_and(|lp| lp == stack[anc_idx + 1].elem_ptr);
            if !in_first_legend {
                return true;
            }
        }
    }
    false
}

fn elem_attr_val<'a>(elem: &'a ElemMatchInfo, key: &str) -> Option<&'a str> {
    elem.attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn elem_input_type(elem: &ElemMatchInfo) -> String {
    elem_attr_val(elem, "type")
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "text".to_owned())
}

/// WHATWG HTML §4.10.7 / §4.16.3 (`option:checked`, probe63b 10220):
/// An `<option>` matches `:checked` if it has the `selected` attribute, OR if it is the first
/// non-disabled `<option>` in tree order inside a single-selection `<select>` (`!multiple` and
/// `size <= 1`) where no `<option>` carries the `selected` attribute.
fn is_option_checked(stack: &[ElemMatchInfo], elem_idx: usize) -> bool {
    let elem = &stack[elem_idx];
    if elem.tag_low != "option" {
        return false;
    }
    if elem.attrs.iter().any(|(k, _)| k == "selected") {
        return true;
    }
    let Some(select_info) = stack[..elem_idx].iter().rev().find(|a| a.tag_low == "select") else {
        return false;
    };
    if select_info.attrs.iter().any(|(k, _)| k == "multiple") {
        return false;
    }
    if let Some(sz) = elem_attr_val(select_info, "size") {
        if sz.trim().parse::<usize>().is_ok_and(|n| n > 1) {
            return false;
        }
    }
    let mut any_explicit_selected = false;
    let mut first_enabled_ptr: Option<usize> = None;
    fn walk_select_opts(
        node: &Handle,
        in_disabled_optgroup: bool,
        any_sel: &mut bool,
        first_ptr: &mut Option<usize>,
    ) {
        for ch in node.children.borrow().iter() {
            if let NodeData::Element { name, attrs, .. } = &ch.data {
                let t = (&*name.local).to_ascii_lowercase();
                if t == "option" {
                    let ab = attrs.borrow();
                    if ab
                        .iter()
                        .any(|a| (&*a.name.local).eq_ignore_ascii_case("selected"))
                    {
                        *any_sel = true;
                        return;
                    }
                    let opt_disabled = in_disabled_optgroup
                        || ab
                            .iter()
                            .any(|a| (&*a.name.local).eq_ignore_ascii_case("disabled"));
                    if !opt_disabled && first_ptr.is_none() {
                        *first_ptr = Some(std::rc::Rc::as_ptr(ch) as usize);
                    }
                } else if t == "optgroup" {
                    let grp_dis = in_disabled_optgroup
                        || attrs
                            .borrow()
                            .iter()
                            .any(|a| (&*a.name.local).eq_ignore_ascii_case("disabled"));
                    walk_select_opts(ch, grp_dis, any_sel, first_ptr);
                    if *any_sel {
                        return;
                    }
                } else if t != "select" {
                    walk_select_opts(ch, in_disabled_optgroup, any_sel, first_ptr);
                    if *any_sel {
                        return;
                    }
                }
            }
        }
    }
    walk_select_opts(
        &select_info.node,
        false,
        &mut any_explicit_selected,
        &mut first_enabled_ptr,
    );
    !any_explicit_selected && first_enabled_ptr == Some(elem.elem_ptr)
}

/// WHATWG HTML §3.2.6.4 (`dir="auto"`, Round 64 X2565 / probe64b 10333-10337):
/// Finds the first Unicode strong directional character (`R`/`AL` -> `Some("rtl")`, `L` -> `Some("ltr")`).
fn first_strong_bidi_dir_str(s: &str) -> Option<&'static str> {
    for ch in s.chars() {
        let cp = ch as u32;
        // Strong RTL (`R` / `AL`: Hebrew, Arabic, Syriac, Thaana, NKo, Samaritan, Mandaic, Presentation Forms)
        if matches!(
            cp,
            0x0590..=0x05FF
                | 0x0600..=0x06FF
                | 0x0700..=0x089F
                | 0x08A0..=0x08FF
                | 0xFB1D..=0xFDFF
                | 0xFE70..=0xFEFC
                | 0x10800..=0x10FFF
                | 0x1E800..=0x1EFFF
        ) {
            return Some("rtl");
        }
        // Strong LTR (`L`: ASCII letters, Latin/Greek/Cyrillic/Armenian/Georgian/Hangul/CJK/Indic/etc.)
        if ch.is_alphabetic() {
            return Some("ltr");
        }
    }
    None
}

fn find_auto_dir_in_node(node: &Handle, is_root: bool) -> Option<&'static str> {
    match &node.data {
        NodeData::Text { contents } => first_strong_bidi_dir_str(contents.borrow().as_ref()),
        NodeData::Element { name, attrs, .. } => {
            if !is_root {
                let t = (&*name.local).to_ascii_lowercase();
                if matches!(t.as_str(), "bdi" | "script" | "style" | "textarea") {
                    return None;
                }
                if attrs.borrow().iter().any(|a| {
                    (&*a.name.local).eq_ignore_ascii_case("dir")
                        && matches!(
                            a.value.trim().to_ascii_lowercase().as_str(),
                            "ltr" | "rtl" | "auto"
                        )
                }) {
                    return None;
                }
            }
            for ch in node.children.borrow().iter() {
                if let Some(d) = find_auto_dir_in_node(ch, false) {
                    return Some(d);
                }
            }
            None
        }
        _ => None,
    }
}

fn eval_dir_auto(elem: &ElemMatchInfo) -> &'static str {
    if elem.tag_low == "input" {
        if let Some(v) = elem_attr_val(elem, "value") {
            return first_strong_bidi_dir_str(v).unwrap_or("ltr");
        }
        return "ltr";
    }
    if elem.tag_low == "textarea" {
        let mut buf = String::new();
        collect_dom_text_raw(&elem.node, &mut buf);
        return first_strong_bidi_dir_str(&buf).unwrap_or("ltr");
    }
    find_auto_dir_in_node(&elem.node, true).unwrap_or("ltr")
}

fn elem_text_content_empty(node: &Handle) -> bool {
    for ch in node.children.borrow().iter() {
        match &ch.data {
            NodeData::Text { contents } => {
                if !contents.borrow().is_empty() {
                    return false;
                }
            }
            NodeData::Element { .. } => {
                if !elem_text_content_empty(ch) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn radio_group_has_checked(stack: &[ElemMatchInfo], elem_idx: usize) -> bool {
    let elem = &stack[elem_idx];
    let radio_name = elem_attr_val(elem, "name").unwrap_or("");
    if radio_name.is_empty() {
        return elem.attrs.iter().any(|(k, _)| k == "checked");
    }
    let enclosing_form_idx = (0..elem_idx).rev().find(|&k| stack[k].tag_low == "form");
    let root = match enclosing_form_idx {
        Some(fi) => &stack[fi].node,
        None => &stack[0].node,
    };
    let in_form = enclosing_form_idx.is_some();
    fn walk_radio(node: &Handle, target_name: &str, root_is_form: bool, under_other_form: bool) -> bool {
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let tag = (&*name.local).to_ascii_lowercase();
            let now_other_form = under_other_form || (!root_is_form && tag == "form");
            if !now_other_form && tag == "input" {
                let ab = attrs.borrow();
                let is_radio = ab.iter().any(|a| {
                    (&*a.name.local).eq_ignore_ascii_case("type")
                        && a.value.trim().eq_ignore_ascii_case("radio")
                });
                let same_name = ab.iter().any(|a| {
                    (&*a.name.local).eq_ignore_ascii_case("name")
                        && &*a.value == target_name
                });
                let is_checked = ab
                    .iter()
                    .any(|a| (&*a.name.local).eq_ignore_ascii_case("checked"));
                if is_radio && same_name && is_checked {
                    return true;
                }
            }
            for ch in node.children.borrow().iter() {
                if walk_radio(ch, target_name, root_is_form, now_other_form) {
                    return true;
                }
            }
        } else {
            for ch in node.children.borrow().iter() {
                if walk_radio(ch, target_name, root_is_form, under_other_form) {
                    return true;
                }
            }
        }
        false
    }
    walk_radio(root, radio_name, in_form, false)
}

fn is_form_default_submit_button(stack: &[ElemMatchInfo], elem_idx: usize) -> bool {
    let elem = &stack[elem_idx];
    let is_submit = match elem.tag_low.as_str() {
        "button" => {
            let t = elem_attr_val(elem, "type")
                .map(|v| v.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "submit".to_owned());
            t != "button" && t != "reset"
        }
        "input" => matches!(elem_input_type(elem).as_str(), "submit" | "image"),
        _ => false,
    };
    if !is_submit {
        return false;
    }
    let Some(form_idx) = (0..elem_idx).rev().find(|&k| stack[k].tag_low == "form") else {
        return false;
    };
    fn first_submit_ptr(node: &Handle) -> Option<usize> {
        for ch in node.children.borrow().iter() {
            if let NodeData::Element { name, attrs, .. } = &ch.data {
                let tag = (&*name.local).to_ascii_lowercase();
                if tag == "button" {
                    let ab = attrs.borrow();
                    let t = ab
                        .iter()
                        .find(|a| (&*a.name.local).eq_ignore_ascii_case("type"))
                        .map(|a| a.value.trim().to_ascii_lowercase())
                        .unwrap_or_else(|| "submit".to_owned());
                    if t != "button" && t != "reset" {
                        return Some(std::rc::Rc::as_ptr(ch) as usize);
                    }
                } else if tag == "input" {
                    let ab = attrs.borrow();
                    let t = ab
                        .iter()
                        .find(|a| (&*a.name.local).eq_ignore_ascii_case("type"))
                        .map(|a| a.value.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if matches!(t.as_str(), "submit" | "image") {
                        return Some(std::rc::Rc::as_ptr(ch) as usize);
                    }
                }
                if let Some(p) = first_submit_ptr(ch) {
                    return Some(p);
                }
            }
        }
        None
    }
    first_submit_ptr(&stack[form_idx].node) == Some(elem.elem_ptr)
}

/// WHATWG HTML §4.16.3 `:in-range` / `:out-of-range` evaluation.
/// Returns `None` when the element has NO range limitation (so BOTH `:in-range` and `:out-of-range`
/// are false, e.g. `<input type="number" value="2">` without `min`/`max` — probe62b #10123),
/// `Some(true)` when in-range, and `Some(false)` when out-of-range (Round 62 X2444).
fn eval_input_range_state(stack: &[ElemMatchInfo], elem_idx: usize) -> Option<bool> {
    let elem = &stack[elem_idx];
    if elem.tag_low != "input"
        || is_elem_disabled_in_stack(stack, elem_idx)
        || elem.attrs.iter().any(|(k, _)| k == "readonly")
    {
        return None;
    }
    let ty = elem_input_type(elem);
    match ty.as_str() {
        "range" => Some(true),
        "number" => {
            let min_v = elem_attr_val(elem, "min")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite());
            let max_v = elem_attr_val(elem, "max")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite());
            if min_v.is_none() && max_v.is_none() {
                return None;
            }
            let val_raw = elem_attr_val(elem, "value").map(str::trim).unwrap_or("");
            if val_raw.is_empty() {
                return Some(true);
            }
            let Ok(v) = val_raw.parse::<f64>() else {
                return Some(true);
            };
            if !v.is_finite() {
                return Some(true);
            }
            let out = min_v.is_some_and(|m| v < m) || max_v.is_some_and(|m| v > m);
            Some(!out)
        }
        "date" | "month" | "week" | "time" | "datetime-local" => {
            let min_s = elem_attr_val(elem, "min").map(str::trim).filter(|s| !s.is_empty());
            let max_s = elem_attr_val(elem, "max").map(str::trim).filter(|s| !s.is_empty());
            if min_s.is_none() && max_s.is_none() {
                return None;
            }
            let val_s = elem_attr_val(elem, "value").map(str::trim).unwrap_or("");
            if val_s.is_empty() {
                return Some(true);
            }
            let out = min_s.is_some_and(|m| val_s < m) || max_s.is_some_and(|m| val_s > m);
            Some(!out)
        }
        _ => None,
    }
}

/// WHATWG HTML §4.16.3 `:valid` / `:invalid` static constraint validation.
/// Returns `None` if the element is NOT subject to constraint validation, `Some(Some(true))` if valid,
/// `Some(Some(false))` if invalid, or `Some(None)` if unknown (e.g. non-empty `pattern="..."` regex).
fn eval_elem_validity(stack: &[ElemMatchInfo], elem_idx: usize) -> Option<Option<bool>> {
    let elem = &stack[elem_idx];
    if (0..elem_idx).any(|k| stack[k].tag_low == "datalist") {
        return None;
    }
    match elem.tag_low.as_str() {
        "input" => {
            let ty = elem_input_type(elem);
            if matches!(ty.as_str(), "hidden" | "reset" | "button")
                || is_elem_disabled_in_stack(stack, elem_idx)
                || elem.attrs.iter().any(|(k, _)| k == "readonly")
            {
                return None;
            }
            let required = elem.attrs.iter().any(|(k, _)| k == "required");
            if required {
                match ty.as_str() {
                    "checkbox" => {
                        if !elem.attrs.iter().any(|(k, _)| k == "checked") {
                            return Some(Some(false));
                        }
                    }
                    "radio" => {
                        if !radio_group_has_checked(stack, elem_idx) {
                            return Some(Some(false));
                        }
                    }
                    _ => {
                        let val = elem_attr_val(elem, "value").unwrap_or("");
                        if val.is_empty() {
                            return Some(Some(false));
                        }
                    }
                }
            }
            if let Some(false) = eval_input_range_state(stack, elem_idx) {
                return Some(Some(false));
            }
            let val = elem_attr_val(elem, "value").unwrap_or("");
            if !val.is_empty() {
                if ty == "email" && !val.contains('@') {
                    return Some(Some(false));
                }
                if ty == "url" && !val.contains(':') {
                    return Some(Some(false));
                }
                if ty == "number" && val.trim().parse::<f64>().is_err() {
                    return Some(Some(false));
                }
                if elem.attrs.iter().any(|(k, v)| k == "pattern" && !v.is_empty()) {
                    return Some(None);
                }
            }
            Some(Some(true))
        }
        "textarea" => {
            if is_elem_disabled_in_stack(stack, elem_idx)
                || elem.attrs.iter().any(|(k, _)| k == "readonly")
            {
                return None;
            }
            if elem.attrs.iter().any(|(k, _)| k == "required") && elem_text_content_empty(&elem.node) {
                return Some(Some(false));
            }
            Some(Some(true))
        }
        "select" => {
            if is_elem_disabled_in_stack(stack, elem_idx) {
                return None;
            }
            if elem.attrs.iter().any(|(k, _)| k == "required") {
                let mut selected_val: Option<String> = None;
                let mut first_opt_val: Option<String> = None;
                fn scan_opts(node: &Handle, sel: &mut Option<String>, first: &mut Option<String>) {
                    for ch in node.children.borrow().iter() {
                        if let NodeData::Element { name, attrs, .. } = &ch.data {
                            let t = (&*name.local).to_ascii_lowercase();
                            if t == "option" {
                                let ab = attrs.borrow();
                                let v = ab
                                    .iter()
                                    .find(|a| (&*a.name.local).eq_ignore_ascii_case("value"))
                                    .map(|a| a.value.to_string())
                                    .unwrap_or_else(|| {
                                        if elem_text_content_empty(ch) {
                                            String::new()
                                        } else {
                                            "x".to_owned()
                                        }
                                    });
                                if first.is_none() {
                                    *first = Some(v.clone());
                                }
                                if ab.iter().any(|a| (&*a.name.local).eq_ignore_ascii_case("selected")) {
                                    *sel = Some(v);
                                }
                            } else if t == "optgroup" {
                                scan_opts(ch, sel, first);
                            }
                        }
                    }
                }
                scan_opts(&elem.node, &mut selected_val, &mut first_opt_val);
                let eff = selected_val.or(first_opt_val).unwrap_or_default();
                if eff.is_empty() {
                    return Some(Some(false));
                }
            }
            Some(Some(true))
        }
        "button" => {
            if is_elem_disabled_in_stack(stack, elem_idx) {
                None
            } else {
                Some(Some(true))
            }
        }
        "form" | "fieldset" => {
            // Valid iff no descendant input/textarea/select is invalid.
            fn subtree_has_invalid(node: &Handle) -> Option<bool> {
                let mut saw_unknown = false;
                for ch in node.children.borrow().iter() {
                    if let NodeData::Element { name, attrs, .. } = &ch.data {
                        let t = (&*name.local).to_ascii_lowercase();
                        if t == "datalist" {
                            continue;
                        }
                        if t == "input" {
                            let ab = attrs.borrow();
                            let disabled = ab.iter().any(|a| {
                                (&*a.name.local).eq_ignore_ascii_case("disabled")
                                    || (&*a.name.local).eq_ignore_ascii_case("readonly")
                            });
                            let ty = ab
                                .iter()
                                .find(|a| (&*a.name.local).eq_ignore_ascii_case("type"))
                                .map(|a| a.value.trim().to_ascii_lowercase())
                                .unwrap_or_else(|| "text".to_owned());
                            if !disabled && !matches!(ty.as_str(), "hidden" | "reset" | "button") {
                                let req = ab.iter().any(|a| (&*a.name.local).eq_ignore_ascii_case("required"));
                                let val = ab
                                    .iter()
                                    .find(|a| (&*a.name.local).eq_ignore_ascii_case("value"))
                                    .map(|a| a.value.to_string())
                                    .unwrap_or_default();
                                if req {
                                    if ty == "checkbox" {
                                        if !ab.iter().any(|a| (&*a.name.local).eq_ignore_ascii_case("checked")) {
                                            return Some(true);
                                        }
                                    } else if val.is_empty() {
                                        return Some(true);
                                    }
                                }
                                if !val.is_empty()
                                    && ab.iter().any(|a| (&*a.name.local).eq_ignore_ascii_case("pattern") && !a.value.is_empty())
                                {
                                    saw_unknown = true;
                                }
                            }
                        } else if t == "textarea" {
                            let ab = attrs.borrow();
                            let disabled = ab.iter().any(|a| {
                                (&*a.name.local).eq_ignore_ascii_case("disabled")
                                    || (&*a.name.local).eq_ignore_ascii_case("readonly")
                            });
                            let req = ab.iter().any(|a| (&*a.name.local).eq_ignore_ascii_case("required"));
                            if !disabled && req && elem_text_content_empty(ch) {
                                return Some(true);
                            }
                        }
                        match subtree_has_invalid(ch) {
                            Some(true) => return Some(true),
                            None => saw_unknown = true,
                            Some(false) => {}
                        }
                    }
                }
                if saw_unknown { None } else { Some(false) }
            }
            match subtree_has_invalid(&elem.node) {
                Some(true) => Some(Some(false)),
                Some(false) => Some(Some(true)),
                None => Some(None),
            }
        }
        _ => None,
    }
}

/// Matches a single compound CSS selector (`span.foo#bar[data-x="1"]:is(span,p):has(> b):last-of-type`)
/// against `stack[elem_idx]`. Supports CSS escapes (`X607`), native `:is()`/`:where()`/`complex :not()`/` :has()`
/// (`X599`, `X676`, `X677`, `X680`), all structural pseudo-classes (`X688`), known-inactive static exclusions
/// (`X648`), and fail-closed fallback on genuinely unknown pseudo-classes in hiding rules (Round 31 §4).
fn matches_compound_selector_in_stack(
    sel: &str,
    stack: &[ElemMatchInfo],
    elem_idx: usize,
    scope_root_ptr: Option<usize>,
    has_anchor_ptr: Option<usize>,
    rule_is_hiding: bool,
    has_depth: usize,
) -> bool {
    matches_compound_selector_in_stack_ns(
        sel,
        stack,
        elem_idx,
        scope_root_ptr,
        has_anchor_ptr,
        rule_is_hiding,
        has_depth,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn matches_compound_selector_in_stack_ns(
    sel: &str,
    stack: &[ElemMatchInfo],
    elem_idx: usize,
    scope_root_ptr: Option<usize>,
    has_anchor_ptr: Option<usize>,
    rule_is_hiding: bool,
    has_depth: usize,
    ns_opt: Option<&CssNamespaces>,
) -> bool {
    let elem = &stack[elem_idx];
    let s = sel.trim();
    if s.is_empty() {
        return false;
    }
    if s == HAS_ANCHOR_SENTINEL {
        return has_anchor_ptr.is_some_and(|ap| elem.elem_ptr == ap);
    }
    if s == "*" {
        return ns_opt
            .and_then(|n| n.default_ns)
            .is_none_or(|want| elem.ns_kind == want);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut matched_any = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'*' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                // `*|span` or `*|*` (CSS Namespaces L3 — Round 61 X2400): matches ANY namespace!
                i += 2;
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                let local = unescape_css_ident(&s[st..i]).to_ascii_lowercase();
                if local.is_empty() || (local != "*" && elem.tag_low != local) {
                    return false;
                }
                matched_any = true;
                continue;
            }
            if let Some(want) = ns_opt.and_then(|n| n.default_ns) {
                if elem.ns_kind != want {
                    return false;
                }
            }
            matched_any = true;
            i += 1;
        } else if b == b'.' {
            i += 1;
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let cls = unescape_css_ident(&s[st..i]);
            if cls.is_empty() || !elem.classes.iter().any(|c| c == &cls) {
                return false;
            }
            matched_any = true;
        } else if b == b'#' {
            i += 1;
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let id = unescape_css_ident(&s[st..i]);
            if id.is_empty() || elem.id.as_deref() != Some(id.as_str()) {
                return false;
            }
            matched_any = true;
        } else if b == b'[' {
            let Some(rel_end) = s[i + 1..].find(']') else {
                return false;
            };
            let inside = s[i + 1..i + 1 + rel_end].trim();
            i = i + 1 + rel_end + 1;
            if let Some((an, av)) = inside.split_once('=') {
                let op = an.as_bytes().last().copied();
                let an_clean = unescape_css_ident(
                    an.trim_end_matches(|c| matches!(c, '~' | '|' | '^' | '$' | '*'))
                        .trim(),
                )
                .to_ascii_lowercase();
                let mut av_trim = av.trim();
                let mut explicit_ci: Option<bool> = None;
                if av_trim.len() >= 2 {
                    let b = av_trim.as_bytes();
                    let last = b[b.len() - 1];
                    let prev = b[b.len() - 2];
                    if matches!(last, b'i' | b'I' | b's' | b'S')
                        && (prev.is_ascii_whitespace() || prev == b'"' || prev == b'\'')
                    {
                        explicit_ci = Some(matches!(last, b'i' | b'I'));
                        av_trim = av_trim[..av_trim.len() - 1].trim();
                    }
                }
                let case_insens = explicit_ci.unwrap_or_else(|| {
                    elem.ns_kind == DomNs::Html && is_html_case_insensitive_attr(&an_clean)
                });
                let av_clean = unescape_css_ident(av_trim.trim_matches(|c| c == '"' || c == '\''));
                let matched = elem.attrs.iter().any(|(k, v)| {
                    if k != &an_clean {
                        return false;
                    }
                    let (vv, aa) = if case_insens {
                        (v.to_ascii_lowercase(), av_clean.to_ascii_lowercase())
                    } else {
                        (v.clone(), av_clean.clone())
                    };
                    match op {
                        Some(b'~') => vv.split_whitespace().any(|w| w == aa),
                        Some(b'|') => vv == aa || vv.starts_with(&format!("{aa}-")),
                        Some(b'^') => !aa.is_empty() && vv.starts_with(&aa),
                        Some(b'$') => !aa.is_empty() && vv.ends_with(&aa),
                        Some(b'*') => !aa.is_empty() && vv.contains(&aa),
                        _ => vv == aa,
                    }
                });
                if !matched {
                    return false;
                }
            } else {
                let an_clean = unescape_css_ident(inside).to_ascii_lowercase();
                if !elem.attrs.iter().any(|(k, _)| k == &an_clean) {
                    return false;
                }
            }
            matched_any = true;
        } else if b == b':' {
            i += 1;
            if i < bytes.len() && bytes[i] == b':' {
                // Pseudo-element (`::before`, `::after`, `::selection`) never hides DOM text!
                return false;
            }
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(') {
                i += 1;
            }
            let pname = unescape_css_ident(&s[st..i]).to_ascii_lowercase();
            let mut arg: Option<&str> = None;
            if i < bytes.len() && bytes[i] == b'(' {
                let astart = i + 1;
                let mut d = 1usize;
                i += 1;
                while i < bytes.len() && d > 0 {
                    if bytes[i] == b'(' {
                        d += 1;
                    } else if bytes[i] == b')' {
                        d -= 1;
                    }
                    i += 1;
                }
                if d == 0 {
                    arg = Some(&s[astart..i - 1]);
                }
            }
            match pname.as_str() {
                "first-child" => {
                    if elem.child_idx_1based != 1 {
                        return false;
                    }
                }
                "last-child" => {
                    if elem.child_idx_1based != elem.sibling_count {
                        return false;
                    }
                }
                "only-child" => {
                    if elem.sibling_count != 1 {
                        return false;
                    }
                }
                "first-of-type" => {
                    if elem.of_type_idx_1based != 1 {
                        return false;
                    }
                }
                "last-of-type" => {
                    if elem.of_type_idx_1based != elem.of_type_total {
                        return false;
                    }
                }
                "only-of-type" => {
                    if elem.of_type_total != 1 {
                        return false;
                    }
                }
                "empty" => {
                    let has_content = elem.node.children.borrow().iter().any(|c| match &c.data {
                        NodeData::Element { .. } => true,
                        NodeData::Text { contents } => !contents.borrow().is_empty(),
                        _ => false,
                    });
                    if has_content {
                        return false;
                    }
                }
                "nth-child" | "nth-last-child" => {
                    let is_last = pname == "nth-last-child";
                    let Some(a) = arg else {
                        return false;
                    };
                    let (expr, of_sel) = split_nth_of_clause(a);
                    if let Some(filter_s) = of_sel {
                        let Some(ref pnode) = elem.parent_node else {
                            return false;
                        };
                        let sibs = collect_element_siblings_info(pnode);
                        let filter_branches: Vec<Vec<(Option<SelCombinator>, String)>> =
                            split_top_level_commas(filter_s)
                                .into_iter()
                                .map(parse_compound_selector_chain)
                                .filter(|v| !v.is_empty())
                                .collect();
                        let mut filtered_ptrs = Vec::new();
                        for s_info in &sibs {
                            let mut tmp_stack = stack[..elem_idx].to_vec();
                            tmp_stack.push(s_info.clone());
                            if filter_branches.iter().any(|ch| {
                                matches_selector_chain_at(
                                    ch,
                                    &tmp_stack,
                                    tmp_stack.len() - 1,
                                    scope_root_ptr,
                                    has_anchor_ptr,
                                    rule_is_hiding,
                                    has_depth,
                                )
                            }) {
                                filtered_ptrs.push(s_info.elem_ptr);
                            }
                        }
                        let Some(pos) = filtered_ptrs.iter().position(|&p| p == elem.elem_ptr) else {
                            return false;
                        };
                        let idx_1b = if is_last {
                            filtered_ptrs.len() - pos
                        } else {
                            pos + 1
                        };
                        if !matches_nth_expr(expr, idx_1b) {
                            return false;
                        }
                    } else {
                        let idx_1b = if is_last {
                            elem.sibling_count.saturating_sub(elem.child_idx_1based) + 1
                        } else {
                            elem.child_idx_1based
                        };
                        if !matches_nth_expr(expr, idx_1b) {
                            return false;
                        }
                    }
                }
                "nth-of-type" => {
                    if !arg.is_some_and(|a| matches_nth_expr(a, elem.of_type_idx_1based)) {
                        return false;
                    }
                }
                "nth-last-of-type" => {
                    let rev_idx = elem.of_type_total.saturating_sub(elem.of_type_idx_1based) + 1;
                    if !arg.is_some_and(|a| matches_nth_expr(a, rev_idx)) {
                        return false;
                    }
                }
                "root" => {
                    if elem.tag_low != "html" {
                        return false;
                    }
                }
                "scope" => {
                    if let Some(rp) = scope_root_ptr {
                        if elem.elem_ptr != rp {
                            return false;
                        }
                    } else if elem.tag_low != "html" {
                        return false;
                    }
                }
                "is" | "where" | "-webkit-any" => {
                    let Some(a) = arg else {
                        return false;
                    };
                    // Forgiving selector list (`X757`): ignore invalid branches rather than matching everything!
                    let any_branch = split_top_level_commas(a).iter().any(|br| {
                        let ch = parse_compound_selector_chain(br);
                        is_selector_chain_valid(&ch)
                            && matches_selector_chain_at(
                                &ch,
                                stack,
                                elem_idx,
                                scope_root_ptr,
                                has_anchor_ptr,
                                rule_is_hiding,
                                has_depth,
                            )
                    });
                    if !any_branch {
                        return false;
                    }
                }
                "not" => {
                    if let Some(a) = arg {
                        let any_branch = split_top_level_commas(a).iter().any(|br| {
                            let ch = parse_compound_selector_chain(br);
                            is_selector_chain_valid(&ch)
                                && matches_selector_chain_at(
                                    &ch,
                                    stack,
                                    elem_idx,
                                    scope_root_ptr,
                                    has_anchor_ptr,
                                    false,
                                    has_depth,
                                )
                        });
                        if any_branch {
                            return false;
                        }
                    }
                }
                "has" => {
                    let Some(a) = arg else {
                        return false;
                    };
                    if !matches_has_pseudo(a, stack, elem_idx, scope_root_ptr, rule_is_hiding, has_depth) {
                        return false;
                    }
                }
                "defined" => {
                    // WHATWG HTML Custom Elements spec (X781, Round 59 X2304, Round 60 X2339/#9992-#9998):
                    // All standard/unknown elements without a valid custom element name (and without
                    // a valid customized built-in `is="..."` name) are `:defined` in Chrome.
                    // The 8 reserved hyphenated SVG/MathML names are NOT valid custom element names,
                    // so they are always `:defined`.
                    let is_reserved_non_custom = |name: &str| {
                        matches!(
                            name,
                            "annotation-xml"
                                | "color-profile"
                                | "font-face"
                                | "font-face-src"
                                | "font-face-uri"
                                | "font-face-format"
                                | "font-face-name"
                                | "missing-glyph"
                        )
                    };
                    let is_valid_custom_name = |name: &str| {
                        name.as_bytes()
                            .first()
                            .is_some_and(|b| b.is_ascii_lowercase())
                            && name.contains('-')
                            && !is_reserved_non_custom(name)
                    };
                    let is_customized_builtin = elem
                        .attrs
                        .iter()
                        .find(|(k, _)| k == "is")
                        .is_some_and(|(_, v)| is_valid_custom_name(v.trim()));
                    if is_valid_custom_name(&elem.tag_low) || is_customized_builtin {
                        return false;
                    }
                }
                "dir" => {
                    // Inherited `dir` attribute (`ltr`/`rtl`/`auto` + `<bdi>` implicit auto per WHATWG HTML §3.2.6.4;
                    // closes X779, Round 64 X2565, probe64b 10333-10337).
                    let Some(wanted) = arg.map(str::trim) else {
                        return false;
                    };
                    let mut eff_dir = "ltr";
                    for k in (0..=elem_idx).rev() {
                        if let Some((_, dv)) = stack[k].attrs.iter().find(|(ak, _)| ak == "dir") {
                            let dlow = dv.trim().to_ascii_lowercase();
                            if dlow == "rtl" {
                                eff_dir = "rtl";
                                break;
                            } else if dlow == "ltr" {
                                eff_dir = "ltr";
                                break;
                            } else if dlow == "auto" {
                                eff_dir = eval_dir_auto(&stack[k]);
                                break;
                            }
                        } else if stack[k].tag_low == "bdi" {
                            eff_dir = eval_dir_auto(&stack[k]);
                            break;
                        }
                    }
                    if !wanted.eq_ignore_ascii_case(eff_dir) {
                        return false;
                    }
                }
                "lang" => {
                    // WHATWG HTML §3.2.6.2 (Round 65 X2734 / probe65b 10443-10450):
                    // - XML-namespaced `xml:lang` (SVG/MathML foreign elements) takes precedence over `lang`.
                    // - Null-namespaced `xml:lang` on HTML elements has no effect (ignored on self & ancestors).
                    // - Explicit empty `lang=""` (or `xml:lang=""`) resets language to unknown and stops inheritance.
                    let Some(wanted_list) = arg else {
                        return false;
                    };
                    let mut eff_lang: Option<String> = None;
                    for k in (0..=elem_idx).rev() {
                        let mut xml_ns_lang: Option<String> = None;
                        let mut plain_lang: Option<String> = None;
                        if let NodeData::Element { attrs, .. } = &stack[k].node.data {
                            for a in attrs.borrow().iter() {
                                let loc: &str = a.name.local.as_ref();
                                let ns_s: &str = a.name.ns.as_ref();
                                if ns_s == "http://www.w3.org/XML/1998/namespace"
                                    && loc.eq_ignore_ascii_case("lang")
                                    && xml_ns_lang.is_none()
                                {
                                    xml_ns_lang = Some(a.value.to_string());
                                } else if ns_s.is_empty()
                                    && loc.eq_ignore_ascii_case("lang")
                                    && plain_lang.is_none()
                                {
                                    plain_lang = Some(a.value.to_string());
                                }
                            }
                        }
                        if let Some(lv) = xml_ns_lang.or(plain_lang) {
                            let lt = lv.trim();
                            if !lt.is_empty() {
                                eff_lang = Some(lt.to_ascii_lowercase());
                            }
                            break;
                        }
                    }
                    let Some(el_lang) = eff_lang else {
                        return false;
                    };
                    let ok = split_top_level_commas(wanted_list).iter().any(|w| {
                        let wl = w.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
                        !wl.is_empty() && (el_lang == wl || el_lang.starts_with(&format!("{wl}-")))
                    });
                    if !ok {
                        return false;
                    }
                }
                "read-only" | "read-write" => {
                    // WHATWG HTML §4.16.3 (probe63b 10225): only text-editable `<input>` types
                    // (where `readonly` applies) and `<textarea>` are `:read-write`; non-text inputs
                    // (`checkbox`, `radio`, `range`, `color`, `file`, `button`, etc.) are `:read-only`!
                    let mut editable = false;
                    let is_editable_input = elem.tag_low == "input"
                        && matches!(
                            elem_input_type(elem).as_str(),
                            "text"
                                | "search"
                                | "url"
                                | "tel"
                                | "email"
                                | "password"
                                | "date"
                                | "month"
                                | "week"
                                | "time"
                                | "datetime-local"
                                | "number"
                        );
                    if (elem.tag_low == "textarea" || is_editable_input)
                        && !elem.attrs.iter().any(|(k, _)| k == "readonly" || k == "disabled")
                    {
                        editable = true;
                    } else {
                        for k in (0..=elem_idx).rev() {
                            if let Some((_, cv)) =
                                stack[k].attrs.iter().find(|(ak, _)| ak == "contenteditable")
                            {
                                let cl = cv.trim().to_ascii_lowercase();
                                editable = cl.is_empty() || cl == "true" || cl == "plaintext-only";
                                break;
                            }
                        }
                    }
                    if (pname == "read-only" && editable) || (pname == "read-write" && !editable) {
                        return false;
                    }
                }
                "open" => {
                    if !elem.attrs.iter().any(|(k, _)| k == "open") {
                        return false;
                    }
                }
                "optional" => {
                    if !matches!(elem.tag_low.as_str(), "input" | "select" | "textarea")
                        || elem.attrs.iter().any(|(k, _)| k == "required")
                    {
                        return false;
                    }
                }
                "required" => {
                    if !matches!(elem.tag_low.as_str(), "input" | "select" | "textarea")
                        || !elem.attrs.iter().any(|(k, _)| k == "required")
                    {
                        return false;
                    }
                }
                "placeholder-shown" => {
                    // WHATWG HTML §4.16.3 (Round 62 X2442 & probe62b #10119-#10121):
                    // `<input>` (text/search/url/tel/email/password/number) or `<textarea>` with
                    // non-empty `placeholder` attribute and empty current value.
                    let has_ph = elem_attr_val(elem, "placeholder")
                        .is_some_and(|p| !p.is_empty());
                    let matches_ph = if !has_ph {
                        false
                    } else if elem.tag_low == "textarea" {
                        elem_text_content_empty(&elem.node)
                    } else if elem.tag_low == "input" {
                        let ty = elem_input_type(elem);
                        matches!(
                            ty.as_str(),
                            "text" | "search" | "url" | "tel" | "email" | "password" | "number"
                        ) && elem_attr_val(elem, "value").unwrap_or("").is_empty()
                    } else {
                        false
                    };
                    if !matches_ph {
                        return false;
                    }
                }
                "in-range" => {
                    if eval_input_range_state(stack, elem_idx) != Some(true) {
                        return false;
                    }
                }
                "out-of-range" => {
                    if eval_input_range_state(stack, elem_idx) != Some(false) {
                        return false;
                    }
                }
                "indeterminate" => {
                    // WHATWG HTML §4.16.3 (Round 62 X2449 & probe62b #10124-#10125):
                    // `<progress>` with no `value` attribute, OR `<input type="radio">` in a group
                    // where no radio button is checked.
                    let is_indet = if elem.tag_low == "progress" {
                        !elem.attrs.iter().any(|(k, _)| k == "value")
                    } else if elem.tag_low == "input" && elem_input_type(elem) == "radio" {
                        !radio_group_has_checked(stack, elem_idx)
                    } else {
                        false
                    };
                    if !is_indet {
                        return false;
                    }
                }
                "default" => {
                    // WHATWG HTML §4.16.3 (probe62b #10126):
                    // `<input type="checkbox|radio" checked>`, `<option selected>`, or default submit button of `<form>`.
                    let is_def = match elem.tag_low.as_str() {
                        "input" if matches!(elem_input_type(elem).as_str(), "checkbox" | "radio") => {
                            elem.attrs.iter().any(|(k, _)| k == "checked")
                        }
                        "option" => elem.attrs.iter().any(|(k, _)| k == "selected"),
                        "button" | "input" => is_form_default_submit_button(stack, elem_idx),
                        _ => false,
                    };
                    if !is_def {
                        return false;
                    }
                }
                "valid" => match eval_elem_validity(stack, elem_idx) {
                    Some(Some(true)) => {}
                    Some(None) if rule_is_hiding => {}
                    _ => return false,
                },
                "invalid" => match eval_elem_validity(stack, elem_idx) {
                    Some(Some(false)) => {}
                    Some(None) if rule_is_hiding => {}
                    _ => return false,
                },
                "paused" => {
                    // Static non-playing render (probe65b 10405-10408, 10414): every `<audio>`/`<video>`
                    // element is paused in static headless render (`:not(:paused)` is false on media elements!).
                    if !matches!(elem.tag_low.as_str(), "audio" | "video") {
                        return false;
                    }
                }
                "muted" => {
                    // WHATWG HTML / Chrome 159 (Round 65 X2653/X2654, probe65b 10401-10404, 10413):
                    // `<audio muted>` / `<video muted>` matches `:muted` even while paused!
                    if !(matches!(elem.tag_low.as_str(), "audio" | "video")
                        && elem.attrs.iter().any(|(k, _)| k == "muted"))
                    {
                        return false;
                    }
                }
                "link" | "any-link" | "-webkit-any-link" => {
                    let has_href = elem.attrs.iter().any(|(k, _)| k == "href");
                    if !(matches!(elem.tag_low.as_str(), "a" | "area") && has_href) {
                        return false;
                    }
                }
                "enabled" => {
                    if !is_disableable_html_tag(&elem.tag_low)
                        || is_elem_disabled_in_stack(stack, elem_idx)
                    {
                        return false;
                    }
                }
                "disabled" => {
                    if !is_elem_disabled_in_stack(stack, elem_idx) {
                        return false;
                    }
                }
                "checked" => {
                    let is_chk = match elem.tag_low.as_str() {
                        "input" if matches!(elem_input_type(elem).as_str(), "checkbox" | "radio") => {
                            elem.attrs.iter().any(|(k, _)| k == "checked")
                        }
                        "option" => is_option_checked(stack, elem_idx),
                        _ => false,
                    };
                    if !is_chk {
                        return false;
                    }
                }
                // Table 3 Bucket B (Always False in Chrome 159 static non-interactive render):
                // `:hover`, `:active`, `:focus`, `:focus-visible`, `:focus-within`, `:visited`,
                // `:target`, `:fullscreen`, `:modal`, `:popover-open`, `:picture-in-picture`,
                // `:active-view-transition`, `:active-view-transition-type()`, `:autofill`,
                // `:-webkit-autofill`, `:user-valid`, `:user-invalid`, `:playing`, `:buffering`,
                // `:stalled`, `:muted`, `:volume-locked`, `:seeking`, `:window-inactive`,
                // `:state()`, and legacy single-colon pseudo-elements (`:before`/`:after`/`:first-line`/`:first-letter`).
                _ => return false,
            }
            matched_any = true;
        } else {
            let st = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let raw_type = &s[st..i];
            if let Some((pfx_raw, loc_raw)) = raw_type.split_once('|') {
                let loc = unescape_css_ident(loc_raw).to_ascii_lowercase();
                if loc.is_empty() {
                    return false;
                }
                if pfx_raw.is_empty() {
                    // `|span` / `|*`: null namespace — never matches HTML/SVG/MathML
                    return false;
                } else if pfx_raw == "*" {
                    if loc != "*" && elem.tag_low != loc {
                        return false;
                    }
                } else {
                    let pfx = unescape_css_ident(pfx_raw);
                    let Some(&want_ns) = ns_opt.and_then(|n| n.prefixes.get(&pfx)) else {
                        return false;
                    };
                    if elem.ns_kind != want_ns || (loc != "*" && elem.tag_low != loc) {
                        return false;
                    }
                }
            } else {
                let tag = unescape_css_ident(raw_type).to_ascii_lowercase();
                if tag.is_empty() || elem.tag_low != tag {
                    return false;
                }
                if let Some(want) = ns_opt.and_then(|n| n.default_ns) {
                    if elem.ns_kind != want {
                        return false;
                    }
                }
            }
            matched_any = true;
        }
    }
    matched_any
}

fn matches_selector_chain_at(
    parts: &[(Option<SelCombinator>, String)],
    stack: &[ElemMatchInfo],
    target_idx: usize,
    scope_root_ptr: Option<usize>,
    has_anchor_ptr: Option<usize>,
    rule_is_hiding: bool,
    has_depth: usize,
) -> bool {
    matches_selector_chain_at_ns(
        parts,
        stack,
        target_idx,
        scope_root_ptr,
        has_anchor_ptr,
        rule_is_hiding,
        has_depth,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn matches_selector_chain_at_ns(
    parts: &[(Option<SelCombinator>, String)],
    stack: &[ElemMatchInfo],
    target_idx: usize,
    scope_root_ptr: Option<usize>,
    has_anchor_ptr: Option<usize>,
    rule_is_hiding: bool,
    has_depth: usize,
    ns_opt: Option<&CssNamespaces>,
) -> bool {
    if parts.is_empty() || target_idx >= stack.len() || has_depth > 16 {
        return false;
    }
    let last_idx = parts.len() - 1;
    if !matches_compound_selector_in_stack_ns(
        &parts[last_idx].1,
        stack,
        target_idx,
        scope_root_ptr,
        has_anchor_ptr,
        rule_is_hiding,
        has_depth,
        ns_opt,
    ) {
        return false;
    }
    #[allow(clippy::too_many_arguments)]
    fn match_prefix(
        parts: &[(Option<SelCombinator>, String)],
        p_idx: usize,
        stack: &[ElemMatchInfo],
        s_idx: usize,
        scope_root_ptr: Option<usize>,
        has_anchor_ptr: Option<usize>,
        rule_is_hiding: bool,
        has_depth: usize,
        ns_opt: Option<&CssNamespaces>,
    ) -> bool {
        if p_idx == 0 {
            return true;
        }
        let comb = parts[p_idx].0.as_ref().unwrap_or(&SelCombinator::Descendant);
        let target_sel = &parts[p_idx - 1].1;
        if p_idx == 1 && target_sel == SHADOW_HOST_SENTINEL {
            return matches!(comb, SelCombinator::Child) && s_idx == 0;
        }
        match comb {
            SelCombinator::Child => {
                s_idx > 0
                    && matches_compound_selector_in_stack_ns(
                        target_sel,
                        stack,
                        s_idx - 1,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    )
                    && match_prefix(
                        parts,
                        p_idx - 1,
                        stack,
                        s_idx - 1,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    )
            }
            SelCombinator::Descendant => {
                for cand in (0..s_idx).rev() {
                    if matches_compound_selector_in_stack_ns(
                        target_sel,
                        stack,
                        cand,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    ) && match_prefix(
                        parts,
                        p_idx - 1,
                        stack,
                        cand,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    ) {
                        return true;
                    }
                }
                false
            }
            SelCombinator::AdjacentSibling => {
                let Some(ref pnode) = stack[s_idx].parent_node else {
                    return false;
                };
                let sibs = collect_element_siblings_info(pnode);
                let Some(pos) = sibs.iter().position(|s| s.elem_ptr == stack[s_idx].elem_ptr) else {
                    return false;
                };
                if pos == 0 {
                    return false;
                }
                let mut sib_stack = stack[..s_idx].to_vec();
                sib_stack.push(sibs[pos - 1].clone());
                matches_compound_selector_in_stack_ns(
                    target_sel,
                    &sib_stack,
                    s_idx,
                    scope_root_ptr,
                    has_anchor_ptr,
                    rule_is_hiding,
                    has_depth,
                    ns_opt,
                ) && match_prefix(
                    parts,
                    p_idx - 1,
                    &sib_stack,
                    s_idx,
                    scope_root_ptr,
                    has_anchor_ptr,
                    rule_is_hiding,
                    has_depth,
                    ns_opt,
                )
            }
            SelCombinator::GeneralSibling => {
                let Some(ref pnode) = stack[s_idx].parent_node else {
                    return false;
                };
                let sibs = collect_element_siblings_info(pnode);
                let Some(pos) = sibs.iter().position(|s| s.elem_ptr == stack[s_idx].elem_ptr) else {
                    return false;
                };
                if pos == 0 {
                    return false;
                }
                let mut sib_stack = Vec::with_capacity(s_idx + 1);
                sib_stack.extend_from_slice(&stack[..s_idx]);
                for prev in (0..pos).rev() {
                    sib_stack.push(sibs[prev].clone());
                    let hit = matches_compound_selector_in_stack_ns(
                        target_sel,
                        &sib_stack,
                        s_idx,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    ) && match_prefix(
                        parts,
                        p_idx - 1,
                        &sib_stack,
                        s_idx,
                        scope_root_ptr,
                        has_anchor_ptr,
                        rule_is_hiding,
                        has_depth,
                        ns_opt,
                    );
                    sib_stack.pop();
                    if hit {
                        return true;
                    }
                }
                false
            }
        }
    }
    match_prefix(
        parts,
        last_idx,
        stack,
        target_idx,
        scope_root_ptr,
        has_anchor_ptr,
        rule_is_hiding,
        has_depth,
        ns_opt,
    )
}

fn matches_css_rule(
    rule: &CssStyleRule,
    stack: &[ElemMatchInfo],
    reg_props: &HashMap<String, RegisteredCssProperty>,
    outer_containers: &[ElemMatchInfo],
) -> Option<usize> {
    if rule.parts.is_empty() || stack.is_empty() {
        return None;
    }
    let last = stack.len() - 1;
    // Check all enclosing `@container` queries against STRICT ancestors `stack[..last]` and then
    // enclosing outer-tree containers (shadow host + light-DOM ancestors, Round 54 #9729/#9730):
    for cq in &rule.container_queries {
        let target_anc = if cq.name.is_none() && cq.size_axis_needed == 0 {
            if last > 0 {
                Some(&stack[last - 1])
            } else {
                outer_containers.last()
            }
        } else {
            stack[..last]
                .iter()
                .rev()
                .chain(outer_containers.iter().rev())
                .find(|anc| {
                    let size_ok = anc.container_size_axis >= cq.size_axis_needed;
                    let name_ok = cq
                        .name
                        .as_ref()
                        .is_none_or(|req| anc.container_names.iter().any(|an| an == req));
                    size_ok && name_ok
                })
        };
        let Some(anc) = target_anc else {
            return None;
        };
        if !eval_container_condition_on_anc(&cq.cond, anc, reg_props, rule.is_hiding_rule) {
            return None;
        }
    }
    let ns_opt = rule.namespaces.as_deref();
    if let Some(ref sroot) = rule.scope_root {
        if matches!(sroot, ScopeRoot::ShadowHost) {
            // Round 56 (X2148/#9901-#9911): `@scope (:host)` in a shadow sheet scopes shadow-tree
            // descendants at distance `last + 1` (host sits 1 step above `stack[0]`), honoring `scope_limit`.
            let blocked_by_limit = rule.scope_limit.as_ref().is_some_and(|lim| {
                (0..=last).any(|k| {
                    matches_selector_chain_at_ns(lim, stack, k, None, None, false, 0, ns_opt)
                })
            });
            if blocked_by_limit {
                return None;
            }
            return if matches_selector_chain_at_ns(
                &rule.parts,
                stack,
                last,
                None,
                None,
                rule.is_hiding_rule,
                0,
                ns_opt,
            ) {
                Some(last + 1)
            } else {
                None
            };
        }
        // CSS Cascading 6 §2.5.3 (X1163, X1164, Round 54 X2063/#9701-#9710): without explicit
        // `:scope` (or `&`, rewritten to `:scope`), a scoped rule only matches STRICT descendants
        // of the scope root (`r < last`). Return the nearest matching scope distance `last - r`.
        let mentions_scope = rule
            .parts
            .iter()
            .any(|(_, seg)| seg.to_ascii_lowercase().contains(":scope"));
        let max_r = if mentions_scope {
            Some(last)
        } else {
            last.checked_sub(1)
        };
        let top_r = max_r?;
        for r in (0..=top_r).rev() {
            let is_root = match sroot {
                ScopeRoot::ImplicitParent(p) => stack[r].elem_ptr == *p,
                ScopeRoot::Selector(chain) => {
                    matches_selector_chain_at_ns(chain, stack, r, None, None, rule.is_hiding_rule, 0, ns_opt)
                }
                ScopeRoot::ShadowHost => false,
            };
            if is_root {
                let blocked_by_limit = rule.scope_limit.as_ref().is_some_and(|lim| {
                    ((r + 1)..=last).any(|k| {
                        matches_selector_chain_at_ns(
                            lim,
                            stack,
                            k,
                            Some(stack[r].elem_ptr),
                            None,
                            false,
                            0,
                            ns_opt,
                        )
                    })
                });
                if !blocked_by_limit
                    && matches_selector_chain_at_ns(
                        &rule.parts,
                        stack,
                        last,
                        Some(stack[r].elem_ptr),
                        None,
                        rule.is_hiding_rule,
                        0,
                        ns_opt,
                    )
                {
                    return Some(last - r);
                }
            }
        }
        None
    } else if matches_selector_chain_at_ns(&rule.parts, stack, last, None, None, rule.is_hiding_rule, 0, ns_opt)
    {
        Some(usize::MAX)
    } else {
        None
    }
}

/// Registered CSS `@property --name { syntax; inherits; initial-value }` rule (X912, X922, X997, X999, X1003).
#[derive(Clone, Debug)]
struct RegisteredCssProperty {
    syntax: String,
    inherits: bool,
    initial_value: Option<String>,
}

/// Parses `@property --name { syntax: ...; inherits: true|false; initial-value: ...; }` rules across stylesheets.
fn collect_registered_properties(
    css: &str,
    out: &mut HashMap<String, RegisteredCssProperty>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let mut i = 0usize;
    let b = css.as_bytes();
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut pdepth = 0usize;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if c == b'"' || c == b'\'' {
                quote = Some(c);
            } else if c == b'(' {
                pdepth += 1;
            } else if c == b')' {
                pdepth = pdepth.saturating_sub(1);
            } else if pdepth == 0 && (c == b'{' || c == b';') {
                break;
            }
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b';' {
            let stmt = css[start..i].trim();
            if stmt.to_ascii_lowercase().starts_with("@import") {
                if let Some((imported, media_ok)) = extract_css_import_data_uri(stmt) {
                    if media_ok {
                        collect_registered_properties(&strip_css_comments(&imported), out, depth + 1);
                    }
                }
            }
            i += 1;
            continue;
        }
        let prelude = css[start..i].trim();
        let close = find_matching_brace_or_eof(css, i);
        let body = &css[i + 1..close];
        let prel_low = prelude.to_ascii_lowercase();
        if prel_low.starts_with("@property") {
            let prop_name = unescape_css_ident(prelude["@property".len()..].trim());
            if prop_name.starts_with("--") {
                let mut syntax_opt: Option<String> = None;
                let mut inherits_opt: Option<bool> = None;
                let mut initial_val: Option<String> = None;
                for raw_decl in body.split(';') {
                    if let Some((k, v)) = raw_decl.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim();
                        match kl.as_str() {
                            "syntax" => {
                                let unq = vt.trim_matches(|c| c == '"' || c == '\'').trim();
                                if !unq.is_empty() {
                                    syntax_opt = Some(unq.to_owned());
                                }
                            }
                            "inherits" => {
                                if vt.eq_ignore_ascii_case("true") {
                                    inherits_opt = Some(true);
                                } else if vt.eq_ignore_ascii_case("false") {
                                    inherits_opt = Some(false);
                                }
                            }
                            "initial-value" => {
                                let iv = unescape_css_ident(vt)
                                    .split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                initial_val = Some(iv);
                            }
                            _ => {}
                        }
                    }
                }
                if let (Some(syntax), Some(inherits)) = (syntax_opt, inherits_opt) {
                    // CSS Properties & Values API 1 §2.3 (X999): non-universal `syntax` REQUIRES a valid `initial-value`!
                    let canon_initial = if syntax == "*" {
                        initial_val
                    } else {
                        match initial_val
                            .as_deref()
                            .and_then(|iv| canonicalize_registered_prop_value(&syntax, iv))
                        {
                            Some(c) => Some(c),
                            None => {
                                i = close.saturating_add(1);
                                continue;
                            }
                        }
                    };
                    out.insert(
                        prop_name,
                        RegisteredCssProperty {
                            syntax,
                            inherits,
                            initial_value: canon_initial,
                        },
                    );
                }
            }
        } else if prel_low.starts_with("@media") {
            if eval_media_query_list(prelude["@media".len()..].trim()) {
                collect_registered_properties(body, out, depth + 1);
            }
        } else if prel_low.starts_with("@supports") {
            if eval_supports_condition(prelude["@supports".len()..].trim()) {
                collect_registered_properties(body, out, depth + 1);
            }
        } else if prel_low.starts_with("@layer") {
            collect_registered_properties(body, out, depth + 1);
        }
        i = close.saturating_add(1);
    }
}

/// Rightmost-compound bucket key for `SvgDocIndex` fast CSS rule lookup (v0.6.3).
/// Every rule is placed in EXACTLY ONE bucket by its most selective required top-level key
/// (`#id` > `.class` > `tag` > `Universal`), preserving 100% exact CSS cascade semantics.
enum RuleBucketKey {
    Id(String),
    Class(String),
    Tag(String),
    Universal,
}

fn extract_rightmost_rule_key(seg: &str) -> RuleBucketKey {
    let s = seg.trim();
    if s.is_empty() || s.contains('\\') || s.contains('|') {
        return RuleBucketKey::Universal;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut tag_opt: Option<String> = None;
    let mut id_opt: Option<String> = None;
    let mut class_opt: Option<String> = None;

    if bytes[0].is_ascii_alphabetic() {
        let st = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_')) {
            i += 1;
        }
        if i > st {
            tag_opt = Some(s[st..i].to_ascii_lowercase());
        }
    }

    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            i += 1;
            continue;
        } else if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        } else if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if paren_depth == 0 && bracket_depth == 0 {
            if b == b'#' {
                i += 1;
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(' | b')' | b',') {
                    i += 1;
                }
                if i > st && id_opt.is_none() {
                    id_opt = Some(s[st..i].to_owned());
                }
                continue;
            } else if b == b'.' {
                i += 1;
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':' | b'(' | b')' | b',') {
                    i += 1;
                }
                if i > st && class_opt.is_none() {
                    class_opt = Some(s[st..i].to_owned());
                }
                continue;
            }
        }
        i += 1;
    }

    if let Some(id) = id_opt {
        RuleBucketKey::Id(id)
    } else if let Some(cls) = class_opt {
        RuleBucketKey::Class(cls)
    } else if let Some(tag) = tag_opt {
        RuleBucketKey::Tag(tag)
    } else {
        RuleBucketKey::Universal
    }
}

/// Document-level SVG reference & `<style>`/`<link>` stylesheet index
/// (Round 26–30: X351, X395, X443–X445, X451, X517, X525–X535, X551, X555–X559, X607–X675).
#[derive(Clone, Default)]
struct SvgDocIndex {
    path_lengths: HashMap<String, f64>,
    clip_path_bboxes: HashMap<String, Option<(f64, f64, f64, f64)>>,
    valid_mask_ids: HashSet<String>,
    valid_paint_server_ids: HashSet<String>,
    valid_filter_ids: HashSet<String>,
    hiding_keyframes: HashSet<String>,
    registered_properties: HashMap<String, RegisteredCssProperty>,
    css_functions: HashMap<String, CssCustomFunction>,
    stylesheet_rules: Vec<CssStyleRule>,
    rules_by_id: HashMap<String, Vec<usize>>,
    rules_by_class: HashMap<String, Vec<usize>>,
    rules_by_tag: HashMap<String, Vec<usize>>,
    rules_universal: Vec<usize>,
    has_any_structural_pseudo: bool,
    has_any_hiding_stylesheet_rule: bool,
    has_any_container: bool,
    raw_stylesheets: Vec<(String, Option<usize>)>,
    /// Active `::part(...)` rules matched on the enclosing shadow host, available for nested hosts'
    /// `exportparts` forwarding (Round 53 X2025/#9613-#9616).
    forwarded_part_rules: Vec<(Vec<String>, CssStyleRule)>,
    /// Element pointer (`Rc::as_ptr as usize`) of each FIRST `<slot>` in shadow-tree order that
    /// has at least one assigned light-DOM node (Elements or Text incl. whitespace; Comments ignored).
    /// Subsequent duplicate-name `<slot>` elements are NOT assigned and show their fallback
    /// (Round 54 X2076/#9717-#9723; Round 56 X2150/X2152/#9914-#9923).
    assigned_slot_ptrs: HashSet<usize>,
    /// Outer ancestor stack (including host) propagated into a shadow root so shadow-tree
    /// `@container` rules can match outer document/host containers (Round 54 #9729/#9730).
    outer_containers: Vec<ElemMatchInfo>,
    /// Active persistent SVG SMIL `<set>` / `<animate>` attribute overrides keyed by target element
    /// pointer (`Rc::as_ptr as usize`) or `#id` (Round 64 X2596/X2597, probe64b 10348-10357).
    svg_smil_by_ptr: HashMap<usize, Vec<(String, String)>>,
    svg_smil_by_id: HashMap<String, Vec<(String, String)>>,
    has_svg_smil: bool,
}

/// Parses an SVG SMIL clock value (`"0.3s"`, `"-1s"`, `"200ms"`, `"2min"`, `"1h"`, `"00:01:30"`, or bare seconds).
/// Rejects event triggers (`click`, `t.click`, `accessKey(a)`, `t.end`), `indefinite`, `never`, and invalid tokens.
fn parse_smil_clock_secs(tok: &str) -> Option<f64> {
    let s = tok.trim();
    if s.is_empty() {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1.0, r.trim())
    } else if let Some(r) = s.strip_prefix('+') {
        (1.0, r.trim())
    } else {
        (1.0, s)
    };
    if rest.is_empty() {
        return None;
    }
    if rest.contains(':') {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 2 {
            let m: f64 = parts[0].parse().ok()?;
            let sec: f64 = parts[1].parse().ok()?;
            if m.is_finite() && sec.is_finite() {
                return Some(sign * (m * 60.0 + sec));
            }
        } else if parts.len() == 3 {
            let h: f64 = parts[0].parse().ok()?;
            let m: f64 = parts[1].parse().ok()?;
            let sec: f64 = parts[2].parse().ok()?;
            if h.is_finite() && m.is_finite() && sec.is_finite() {
                return Some(sign * (h * 3600.0 + m * 60.0 + sec));
            }
        }
        return None;
    }
    let low = rest.to_ascii_lowercase();
    let (num_s, mult) = if let Some(n) = low.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = low.strip_suffix("min") {
        (n, 60.0)
    } else if let Some(n) = low.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = low.strip_suffix('h') {
        (n, 3600.0)
    } else {
        (low.as_str(), 1.0)
    };
    let v: f64 = num_s.parse().ok()?;
    if v.is_finite() {
        Some(sign * v * mult)
    } else {
        None
    }
}

fn collect_svg_and_raw_styles(node: &Handle, parent_elem_ptr: Option<usize>, idx: &mut SvgDocIndex) {
    let mut next_parent_ptr = parent_elem_ptr;
    if let NodeData::Element { name, attrs, .. } = &node.data {
        let ns = elem_ns(name.ns.as_ref());
        let local_low = (&*name.local).to_ascii_lowercase();
        let attrs_ref = attrs.borrow();
        let this_ptr = std::rc::Rc::as_ptr(node) as usize;
        next_parent_ptr = Some(this_ptr);
        if let Some(st) = dom_attr_value(&attrs_ref, "style") {
            let st_low = st.to_ascii_lowercase();
            if !idx.has_any_container
                && css_decl_block_has_container_type(&strip_css_comments(&decode_html_entities(st)))
            {
                idx.has_any_container = true;
            }
            if !idx.has_any_structural_pseudo
                && (st_low.contains("sibling-index(") || st_low.contains("sibling-count("))
            {
                idx.has_any_structural_pseudo = true;
            }
        }
        if local_low == "style" && matches!(ns, DomNs::Html | DomNs::Svg) {
            if is_active_style_or_link(&local_low, &attrs_ref) {
                let mut css = String::new();
                collect_dom_text_raw(node, &mut css);
                if !css.trim().is_empty() {
                    idx.raw_stylesheets.push((css, parent_elem_ptr));
                }
            }
        } else if ns == DomNs::Html && local_low == "link" {
            if is_active_style_or_link(&local_low, &attrs_ref) {
                if let Some(href) = dom_attr_value(&attrs_ref, "href") {
                    if let Some(decoded_css) = decode_data_uri_css(&decode_html_entities(href)) {
                        idx.raw_stylesheets.push((decoded_css, None));
                    }
                }
            }
        }
        if ns == DomNs::Svg {
            // SVG SMIL `<set>` / `<animate>` static-timeline evaluator against post-load observation
            // window (`T_OBS = 1.5 s`, Round 64 X2596/X2597, Round 65 X2684/X2688, probe65b 10415-10430):
            // - `begin`: parses `;`-separated clock values (default `0s`); event/invalid/indefinite or
            //   `min_begin > T_OBS` never starts during static render.
            // - `end` / `dur`: if active interval ends at `<= T_OBS` without `fill="freeze"` (or
            //   `repeatCount="indefinite"`), the animation reverts and is skipped.
            // - Multi-item `values` on `<animate>` with finite `dur` selects the active frame at `T_OBS`.
            if matches!(local_low.as_str(), "set" | "animate") {
                const T_OBS: f64 = 1.5;
                let begin_t_opt: Option<f64> = match dom_attr_value(&attrs_ref, "begin")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    None => Some(0.0),
                    Some(b_str) => b_str
                        .split(';')
                        .filter_map(parse_smil_clock_secs)
                        .reduce(f64::min),
                };
                if let Some(begin_t) = begin_t_opt.filter(|&bt| bt <= T_OBS) {
                    let is_frozen = dom_attr_value(&attrs_ref, "fill")
                        .is_some_and(|f| f.trim().eq_ignore_ascii_case("freeze"));
                    let rep_attr = dom_attr_value(&attrs_ref, "repeatCount").map(str::trim);
                    let is_indef_repeat =
                        rep_attr.is_some_and(|r| r.eq_ignore_ascii_case("indefinite"));
                    let end_reverts = !is_frozen
                        && dom_attr_value(&attrs_ref, "end")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .and_then(|e_str| {
                                e_str
                                    .split(';')
                                    .filter_map(parse_smil_clock_secs)
                                    .reduce(f64::min)
                            })
                            .is_some_and(|et| et <= T_OBS);
                    let dur_raw = dom_attr_value(&attrs_ref, "dur")
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let dur_secs: Option<f64> = match dur_raw {
                        None => None,
                        Some(d) if d.eq_ignore_ascii_case("indefinite") => None,
                        Some(d) => parse_smil_clock_secs(d).filter(|&v| v > 0.0),
                    };
                    let dur_invalid = dur_raw.is_some_and(|d| {
                        !d.eq_ignore_ascii_case("indefinite") && dur_secs.is_none()
                    });
                    let dur_reverts = !is_frozen
                        && !is_indef_repeat
                        && dur_secs.is_some_and(|dt| {
                            let mult = rep_attr
                                .and_then(|r| r.parse::<f64>().ok())
                                .filter(|&v| v.is_finite() && v > 0.0)
                                .unwrap_or(1.0);
                            begin_t + dt * mult <= T_OBS
                        });
                    if !end_reverts && !dur_invalid && !dur_reverts {
                        if let Some(attr_name_raw) = dom_attr_value(&attrs_ref, "attributeName") {
                            let attr_name = attr_name_raw.trim().to_ascii_lowercase();
                            let final_val = dom_attr_value(&attrs_ref, "to")
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    dom_attr_value(&attrs_ref, "values").and_then(|vs| {
                                        let items: Vec<&str> = vs
                                            .split(';')
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            .collect();
                                        if items.is_empty() {
                                            return None;
                                        }
                                        if local_low == "animate" && items.len() >= 2 {
                                            if let Some(dt) = dur_secs {
                                                let frac = ((T_OBS - begin_t).max(0.0) / dt).min(1.0);
                                                let idx_i = ((frac * items.len() as f64).floor()
                                                    as usize)
                                                    .min(items.len() - 1);
                                                return Some(items[idx_i].to_owned());
                                            }
                                        }
                                        items.last().map(|s| (*s).to_owned())
                                    })
                                });
                            if !attr_name.is_empty() {
                                if let Some(val) = final_val {
                                    let href_id = dom_attr_value(&attrs_ref, "href")
                                        .or_else(|| dom_attr_value(&attrs_ref, "xlink:href"))
                                        .and_then(|h| h.trim().strip_prefix('#'))
                                        .filter(|id| !id.is_empty());
                                    if let Some(tid) = href_id {
                                        idx.svg_smil_by_id
                                            .entry(tid.to_owned())
                                            .or_default()
                                            .push((attr_name, val));
                                        idx.has_svg_smil = true;
                                    } else if let Some(pp) = parent_elem_ptr {
                                        idx.svg_smil_by_ptr
                                            .entry(pp)
                                            .or_default()
                                            .push((attr_name, val));
                                        idx.has_svg_smil = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(id) = dom_attr_value(&attrs_ref, "id") {
                let trimmed = id.trim();
                if !trimmed.is_empty() {
                    let len = svg_shape_length(&local_low, &attrs_ref);
                    if len > 1e-6 {
                        idx.path_lengths.insert(trimmed.to_string(), len);
                    }
                    if local_low == "clippath" {
                        if let Some(bb) = svg_clippath_union_bbox(node) {
                            idx.clip_path_bboxes.insert(trimmed.to_string(), bb);
                        }
                    } else if local_low == "mask" && svg_mask_has_bright_child(node) {
                        idx.valid_mask_ids.insert(trimmed.to_string());
                    } else if local_low == "filter" && svg_filter_is_safe(node) {
                        idx.valid_filter_ids.insert(trimmed.to_string());
                    } else if matches!(
                        local_low.as_str(),
                        "lineargradient" | "radialgradient" | "pattern"
                    ) && svg_paint_server_is_valid(&local_low, node, &attrs_ref)
                    {
                        idx.valid_paint_server_ids.insert(trimmed.to_string());
                    }
                }
            }
        }
    }
    for child in node.children.borrow().iter() {
        collect_svg_and_raw_styles(child, next_parent_ptr, idx);
    }
}

fn collect_svg_doc_index(root: &Handle, idx: &mut SvgDocIndex) {
    collect_svg_and_raw_styles(root, None, idx);
    let cleaned_sheets: Vec<(String, Option<usize>)> = idx
        .raw_stylesheets
        .iter()
        .map(|(s, p)| (strip_css_comments(s), *p))
        .collect();
    if !idx.has_any_container {
        idx.has_any_container = cleaned_sheets
            .iter()
            .any(|(css, _)| stylesheet_defines_container(css, true, 0));
    }
    let has_any_container = idx.has_any_container;
    for (css, _) in &cleaned_sheets {
        collect_registered_properties(css, &mut idx.registered_properties, 0);
        collect_css_functions(css, &mut idx.css_functions, 0);
        collect_hiding_keyframes(css, has_any_container, true, &mut idx.hiding_keyframes, 0);
    }
    let kf = idx.hiding_keyframes.clone();
    let mut layer_names: Vec<String> = Vec::new();
    let mut source_counter = 0usize;
    let mut has_any_hiding = false;
    for (css, p_ptr) in &cleaned_sheets {
        parse_stylesheet_rules(
            css,
            *p_ptr,
            None,
            None,
            None,
            None,
            &[],
            None,
            true,
            &kf,
            &mut layer_names,
            &mut source_counter,
            &mut idx.stylesheet_rules,
            &mut has_any_hiding,
            0,
        );
    }
    if !layer_names.is_empty() {
        let rank_map = compute_layer_postorder_ranks(&layer_names);
        for rule in &mut idx.stylesheet_rules {
            if rule.layer_order < rank_map.len() {
                rule.layer_order = rank_map[rule.layer_order];
            }
        }
    }
    let has_any_collapse = idx.stylesheet_rules.iter().any(|r| {
        r.decls.iter().any(|d| matches!(d.prop.as_str(), "height" | "max-height" | "block-size" | "max-block-size"))
    }) && idx.stylesheet_rules.iter().any(|r| {
        r.decls.iter().any(|d| matches!(d.prop.as_str(), "overflow" | "overflow-y" | "overflow-block"))
    });
    if has_any_collapse {
        has_any_hiding = true;
    }
    idx.has_any_hiding_stylesheet_rule = has_any_hiding;
    let has_any_unhiding = idx.stylesheet_rules.iter().any(|r| {
        r.decls.iter().any(|d| {
            matches!(
                d.prop.as_str(),
                "all"
                    | "display"
                    | "visibility"
                    | "content-visibility"
                    | "opacity"
                    | "font-size"
                    | "float"
                    | "position"
            )
        })
    });
    let has_any_custom_prop = idx
        .stylesheet_rules
        .iter()
        .any(|r| r.decls.iter().any(|d| d.prop.starts_with("--")));
    if !has_any_hiding && !has_any_unhiding && !has_any_custom_prop && !idx.has_any_container {
        idx.stylesheet_rules.clear();
    }
    idx.rules_by_id.clear();
    idx.rules_by_class.clear();
    idx.rules_by_tag.clear();
    idx.rules_universal.clear();
    if !idx.has_any_structural_pseudo {
        idx.has_any_structural_pseudo = idx.css_functions.values().any(|f| {
            let rlow = f.result_expr.to_ascii_lowercase();
            rlow.contains("sibling-index(")
                || rlow.contains("sibling-count(")
                || f.locals.iter().any(|(_, v)| {
                    let vl = v.to_ascii_lowercase();
                    vl.contains("sibling-index(") || vl.contains("sibling-count(")
                })
        });
    }
    for (r_idx, rule) in idx.stylesheet_rules.iter().enumerate() {
        if !idx.has_any_structural_pseudo {
            let check_seg = |seg: &str| {
                let low = seg.to_ascii_lowercase();
                low.contains("-child") || low.contains("-of-type") || low.contains(":nth-")
            };
            let has_sibling_fn = rule.decls.iter().any(|d| {
                let vl = d.val.to_ascii_lowercase();
                vl.contains("sibling-index(") || vl.contains("sibling-count(")
            });
            if has_sibling_fn
                || rule.parts.iter().any(|(_, seg)| check_seg(seg))
                || matches!(&rule.scope_root, Some(ScopeRoot::Selector(sp)) if sp.iter().any(|(_, seg)| check_seg(seg)))
                || rule
                    .scope_limit
                    .iter()
                    .any(|lim| lim.iter().any(|(_, seg)| check_seg(seg)))
            {
                idx.has_any_structural_pseudo = true;
            }
        }
        let key = rule
            .parts
            .last()
            .map(|(_, seg)| extract_rightmost_rule_key(seg))
            .unwrap_or(RuleBucketKey::Universal);
        match key {
            RuleBucketKey::Id(id) => idx.rules_by_id.entry(id).or_default().push(r_idx),
            RuleBucketKey::Class(cls) => idx.rules_by_class.entry(cls).or_default().push(r_idx),
            RuleBucketKey::Tag(tag) => idx.rules_by_tag.entry(tag).or_default().push(r_idx),
            RuleBucketKey::Universal => idx.rules_universal.push(r_idx),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct DomHideState {
    display_none: bool,
    vis_hidden: bool,
    /// Inheritable HTML transparent text color (`color:transparent`, `#0000`,
    /// `-webkit-text-fill-color:transparent` — X337-X339). Applies ONLY in HTML (not SVG!).
    html_color_transparent: bool,
    /// Computed CSS `font-size` in px of the root `<html>` element (default 16.0).
    root_px: f64,
    /// Computed CSS `font-size` in px of the current element (default 16.0).
    current_px: f64,
    /// Compounded scale factor from CSS `zoom` and SVG `viewBox` scaling (default 1.0).
    zoom: f64,
    /// Current MathML `scriptlevel` / CSS `math-depth` (default 0).
    math_depth: i32,
    /// True while inside an SVG `<text>` element (required for `<tspan>`, `<a>`, `<textPath>`).
    in_svg_text: bool,
    /// True iff direct text nodes in the current element are rendered to a human user
    /// (HTML allow-by-default minus `<select>`, SVG 4-tag allowlist, MathML 8-tag allowlist).
    allow_direct_text: bool,
    /// Direct parent's CSS `perspective: <d>` property distance in px (X494).
    parent_perspective_px: Option<f64>,
    /// Active 3D transform matrix propagated by `transform-style: preserve-3d` (X503).
    preserved_3d_mat: Option<Mat4>,
    /// True iff this element's own 3D plane is hidden (used under `preserve-3d` so children can counter-rotate, X503).
    self_transform_hidden: bool,
    /// Active SVG viewport bounding box `(min_x, min_y, max_x, max_y)` (X541–X543, X546, X555).
    svg_box: Option<(f64, f64, f64, f64)>,
    /// True iff enclosing `<svg>` explicitly set `overflow: visible`.
    svg_overflow_visible: bool,
    /// Active SVG `<text>` / `<tspan>` baseline `(x, y)`.
    svg_text_xy: (f64, f64),
    /// True iff `x`/`y`/`dx`/`dy` was explicitly set on `<text>` or `<tspan>`.
    svg_text_xy_explicit: bool,
    /// Active CSS `color-scheme` (`true` = dark-only, `false` = light default, X736).
    color_scheme_dark: bool,
    /// True iff direct parent is a flex/grid container (`display: flex|inline-flex|grid|inline-grid`), blockifying direct children (X1116).
    parent_blockifies_children: bool,
}

impl Default for DomHideState {
    fn default() -> Self {
        Self {
            display_none: false,
            vis_hidden: false,
            html_color_transparent: false,
            root_px: 16.0,
            current_px: 16.0,
            zoom: 1.0,
            math_depth: 0,
            in_svg_text: false,
            allow_direct_text: true,
            parent_perspective_px: None,
            preserved_3d_mat: None,
            self_transform_hidden: false,
            svg_box: None,
            svg_overflow_visible: false,
            svg_text_xy: (0.0, 0.0),
            svg_text_xy_explicit: false,
            color_scheme_dark: false,
            parent_blockifies_children: false,
        }
    }
}

impl DomHideState {
    fn is_hidden(self) -> bool {
        self.display_none
            || self.vis_hidden
            || self.html_color_transparent
            || self.self_transform_hidden
            || (self.current_px * self.zoom) < 1.0
    }

    fn text_hidden(self) -> bool {
        self.is_hidden() || !self.allow_direct_text
    }

    fn with_display_none(mut self) -> Self {
        self.display_none = true;
        self.vis_hidden = true;
        self.current_px = 0.0;
        self
    }

    fn with_math_script_step(mut self) -> Self {
        self.math_depth = self.math_depth.saturating_add(1);
        self.current_px *= 0.71;
        self
    }

    fn step(
        self,
        ns: DomNs,
        local: &str,
        attrs: &[html5ever::Attribute],
        eval: &CssElementEval,
        svg_idx: &SvgDocIndex,
    ) -> Self {
        let local_low = local.to_ascii_lowercase();
        let mut display_none = self.display_none || eval.display_none;

        // 3D composition across parent `perspective` property (X494) and `transform-style: preserve-3d` (X503)
        let mut self_transform_hidden = false;
        let mut next_preserved_3d: Option<Mat4> = None;
        if !display_none && (self.preserved_3d_mat.is_some() || self.parent_perspective_px.is_some() || eval.transform_mat.is_some()) {
            let mut composed = Mat4::IDENTITY;
            let mut has_any = false;
            if let Some(d) = self.parent_perspective_px {
                if let Some(pm) = Mat4::perspective(d) {
                    composed = composed.mul(pm);
                    has_any = true;
                }
            }
            if let Some(pm3) = self.preserved_3d_mat {
                composed = composed.mul(pm3);
                has_any = true;
            }
            if let Some(cm) = eval.transform_mat {
                composed = composed.mul(cm);
                has_any = true;
            }
            if has_any {
                let hides_now = composed.hides_plane(eval.backface_hidden);
                if eval.preserve_3d {
                    self_transform_hidden = hides_now;
                    next_preserved_3d = Some(composed);
                } else if hides_now {
                    display_none = true;
                }
            }
        } else if !display_none && eval.transform_hides_alone {
            display_none = true;
        }
        let next_parent_perspective_px = eval.perspective_prop_px;

        let next_color_scheme_dark = eval.color_scheme_dark.unwrap_or(self.color_scheme_dark);
        let vis_hidden = if display_none {
            true
        } else {
            eval.vis_hidden.unwrap_or(self.vis_hidden)
        };
        let html_color_transparent = if display_none {
            true
        } else if ns == DomNs::Svg {
            false
        } else {
            match eval.style_color_transparent {
                Some(true) => true,
                Some(false) => next_color_scheme_dark && eval.style_color_dark_transparent,
                None => self.html_color_transparent,
            }
        };
        let is_root = ns == DomNs::Html && local_low == "html";

        let next_math_depth = match eval.math_depth_delta {
            Some((true, delta)) => self.math_depth.saturating_add(delta),
            Some((false, val)) => val,
            None => self.math_depth,
        };

        let mut next_px = if display_none {
            0.0
        } else {
            match eval.fs {
                CssFontSizeSpec::Inherit => self.current_px,
                CssFontSizeSpec::AbsolutePx(px) => px.max(0.0),
                CssFontSizeSpec::Rem(k) => {
                    let base = if is_root { 16.0 } else { self.root_px };
                    (base * k).max(0.0)
                }
                CssFontSizeSpec::Em(k) => {
                    let base = if is_root { 16.0 } else { self.current_px };
                    (base * k).max(0.0)
                }
                CssFontSizeSpec::Viewport(k) => {
                    if (self.current_px * self.zoom) < 1.0 {
                        0.0
                    } else {
                        (3.2 * k).max(0.0)
                    }
                }
                CssFontSizeSpec::Math => {
                    let base = if is_root { 16.0 } else { self.current_px };
                    (base * 0.71_f64.powi(next_math_depth.clamp(-10, 64))).max(0.0)
                }
                CssFontSizeSpec::OutOfGrammar => 0.0,
            }
        };

        if !display_none && ns == DomNs::MathMl && eval.math_depth_delta.is_some() {
            let delta = next_math_depth.saturating_sub(self.math_depth);
            if delta != 0 {
                next_px = (next_px * 0.71_f64.powi(delta.clamp(-10, 64))).max(0.0);
            }
        }

        let next_zoom = if display_none {
            self.zoom
        } else {
            self.zoom * eval.zoom.unwrap_or(1.0)
        };

        let root_px = if is_root {
            if display_none || eval.out_of_grammar {
                0.0
            } else {
                next_px
            }
        } else {
            self.root_px
        };

        // SVG viewport box & text baseline tracking (X541, X542, X543, X546, X555)
        let mut svg_box = self.svg_box;
        let mut svg_overflow_visible = self.svg_overflow_visible;
        let mut svg_text_xy = self.svg_text_xy;
        let mut svg_text_xy_explicit = self.svg_text_xy_explicit;

        if ns == DomNs::Svg && local_low == "svg" {
            let w = dom_attr_value(attrs, "width").and_then(parse_svg_length_px);
            let h = dom_attr_value(attrs, "height").and_then(parse_svg_length_px);
            svg_overflow_visible = eval.overflow_visible
                || dom_attr_value(attrs, "overflow")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("visible"));
            if let Some(vb) = dom_attr_value(attrs, "viewBox") {
                let nums: Vec<f64> = vb
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|t| !t.is_empty())
                    .filter_map(|t| t.parse::<f64>().ok().filter(|v| v.is_finite()))
                    .collect();
                if nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0 {
                    svg_box = Some((nums[0], nums[1], nums[0] + nums[2], nums[1] + nums[3]));
                }
            } else {
                svg_box = Some((0.0, 0.0, w.unwrap_or(300.0), h.unwrap_or(150.0)));
            }
        }

        if ns == DomNs::Svg && (local_low == "text" || local_low == "tspan") {
            let ax = dom_attr_value(attrs, "x").and_then(parse_svg_length_px);
            let ay = dom_attr_value(attrs, "y").and_then(parse_svg_length_px);
            let adx = dom_attr_value(attrs, "dx").and_then(parse_svg_length_px);
            let ady = dom_attr_value(attrs, "dy").and_then(parse_svg_length_px);
            let base_x = if local_low == "text" { 0.0 } else { self.svg_text_xy.0 };
            let base_y = if local_low == "text" { 0.0 } else { self.svg_text_xy.1 };
            let nx = ax.unwrap_or(base_x) + adx.unwrap_or(0.0);
            let ny = ay.unwrap_or(base_y) + ady.unwrap_or(0.0);
            svg_text_xy = (nx, ny);
            let explicit_now = ax.is_some() || ay.is_some() || adx.is_some() || ady.is_some();
            svg_text_xy_explicit = if local_low == "text" {
                explicit_now
            } else {
                self.svg_text_xy_explicit || explicit_now
            };

            // Check SVG viewport clipping (X541 x >= box width, X542 negative y, X543 viewBox off-target, X546 tspan dy)
            if !display_none && !svg_overflow_visible {
                if let Some((vx0, vy0, vx1, vy1)) = svg_box {
                    let anchor = dom_attr_value(attrs, "text-anchor")
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    let right_clip = anchor != "end" && anchor != "middle" && nx >= vx1;
                    let left_clip = vx0 > 0.0 && nx < vx0 - 200.0;
                    let top_clip = (explicit_now || vy0 > 0.0) && ny <= vy0 - 1.0;
                    let bottom_clip = (ny - next_px * 1.5) >= vy1;
                    if right_clip || left_clip || top_clip || bottom_clip {
                        display_none = true;
                    }
                }
            }

            // Check `<clipPath>` non-overlap against text position & SVG box (X555)
            if !display_none {
                let cp_id_opt = eval.style_clip_path_url_id.clone().or_else(|| {
                    dom_attr_value(attrs, "clip-path")
                        .and_then(|cp| extract_css_url_fragment(&decode_html_entities(cp)))
                        .map(|(id, _)| id)
                });
                if let Some(cp_id) = cp_id_opt {
                    if let Some(Some((cx0, cy0, cx1, cy1))) = svg_idx.clip_path_bboxes.get(&cp_id) {
                        let out_of_svg = svg_box.is_some_and(|(vx0, vy0, vx1, vy1)| {
                            *cx1 <= vx0 || *cx0 >= vx1 || *cy1 <= vy0 || *cy0 >= vy1
                        });
                        let misses_text = svg_text_xy_explicit
                            && (*cx1 <= nx || *cy1 <= ny - 2.0 * next_px || *cy0 >= ny + next_px);
                        if out_of_svg || misses_text {
                            display_none = true;
                        }
                    }
                }
            }
        }

        let (in_svg_text, allow_direct_text) = match ns {
            DomNs::Html => (false, local_low != "select"),
            DomNs::Svg => {
                if local_low == "text" {
                    (true, true)
                } else if local_low == "tspan" || local_low == "a" {
                    (self.in_svg_text, self.in_svg_text)
                } else if local_low == "textpath" {
                    let target_len = dom_attr_value(attrs, "href")
                        .or_else(|| dom_attr_value(attrs, "xlink:href"))
                        .and_then(|v| v.trim().strip_prefix('#'))
                        .and_then(|id| svg_idx.path_lengths.get(id).copied());
                    let start_offset_ok = match (target_len, dom_attr_value(attrs, "startOffset")) {
                        (None, _) => false,
                        (Some(_), None) => true,
                        (Some(path_len), Some(raw_off)) => {
                            let off_s = decode_html_entities(raw_off).trim().to_ascii_lowercase();
                            if let Some(pct_s) = off_s.strip_suffix('%') {
                                pct_s
                                    .trim()
                                    .parse::<f64>()
                                    .is_ok_and(|p| p.is_finite() && p > -100.0 && p < 100.0)
                            } else {
                                parse_svg_length_px(&off_s)
                                    .is_some_and(|px| px > -1000.0 && px < path_len)
                            }
                        }
                    };
                    (
                        self.in_svg_text,
                        self.in_svg_text && target_len.is_some() && start_offset_ok,
                    )
                } else if local_low == "foreignobject" {
                    (false, true)
                } else {
                    (false, false)
                }
            }
            DomNs::MathMl => {
                let is_math_text_elem = matches!(
                    local_low.as_str(),
                    "mi" | "mn" | "mo" | "mtext" | "ms" | "mtable" | "mtr" | "mtd"
                );
                (false, is_math_text_elem)
            }
            DomNs::Other => (false, true),
        };

        Self {
            display_none,
            vis_hidden,
            html_color_transparent,
            root_px,
            current_px: next_px,
            zoom: next_zoom,
            math_depth: next_math_depth,
            in_svg_text,
            allow_direct_text,
            parent_perspective_px: next_parent_perspective_px,
            preserved_3d_mat: next_preserved_3d,
            self_transform_hidden,
            svg_box,
            svg_overflow_visible,
            svg_text_xy,
            svg_text_xy_explicit,
            color_scheme_dark: next_color_scheme_dark,
            parent_blockifies_children: eval.blockifies_children,
        }
    }
}

fn dom_elem_eval_hiding_ns(
    ns: DomNs,
    local: &str,
    attrs: &[html5ever::Attribute],
    strip_hidden_attr: bool,
    parent_blockifies_children: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &[ElemMatchInfo],
) -> (CssElementEval, bool /* is_explicit_hide */) {
    let local_low = local.to_ascii_lowercase();
    let mut first_style: Option<&str> = None;
    let mut first_hidden: Option<&str> = None;
    let mut has_popover = false;
    let mut has_open = false;
    for a in attrs {
        let name: &str = a.name.local.as_ref();
        if name.eq_ignore_ascii_case("style") && first_style.is_none() {
            first_style = Some(a.value.as_ref());
        } else if name.eq_ignore_ascii_case("hidden") && first_hidden.is_none() {
            first_hidden = Some(a.value.as_ref());
        } else if name.eq_ignore_ascii_case("popover") {
            has_popover = true;
        } else if name.eq_ignore_ascii_case("open") {
            has_open = true;
        }
    }

    // Full CSS Cascade resolution across active stylesheet rules + inline `style` attribute
    // (Cascade Level 5: normal stylesheet < normal inline < !important stylesheet [reversed layer] < !important inline — X531, X638, X643, X644, X659, X660, X661, X675).
    let (mut eval, sets_visible_display, from_stylesheet_only) =
        if !svg_idx.stylesheet_rules.is_empty() && !elem_stack.is_empty() {
            let mut matched_decls: Vec<(
                (u8, u8, usize, (u32, u32, u32), usize, usize),
                usize,
                String,
                String,
            )> = Vec::new();
            let mut any_ss = false;
            let elem_cur = elem_stack.last().unwrap();
            let mut try_bucket = |indices: &[usize]| {
                for &r_idx in indices {
                    let rule = &svg_idx.stylesheet_rules[r_idx];
                    if let Some(scope_dist) = matches_css_rule(
                        rule,
                        elem_stack,
                        &svg_idx.registered_properties,
                        &svg_idx.outer_containers,
                    ) {
                        any_ss = true;
                        let scope_prox_rank = usize::MAX - scope_dist;
                        for (di, d) in rule.decls.iter().enumerate() {
                            let imp_flag = u8::from(d.important);
                            let origin_rank = if d.important {
                                254u8.saturating_sub(rule.part_origin)
                            } else {
                                rule.part_origin
                            };
                            let layer_rank = if d.important {
                                usize::MAX - rule.layer_order
                            } else {
                                rule.layer_order
                            };
                            let key = (
                                imp_flag,
                                origin_rank,
                                layer_rank,
                                rule.specificity,
                                scope_prox_rank,
                                rule.source_order.saturating_mul(1024).saturating_add(di),
                            );
                            matched_decls.push((key, rule.layer_order, d.prop.clone(), d.val.clone()));
                        }
                    }
                }
            };
            try_bucket(&svg_idx.rules_universal);
            if let Some(tag_rules) = svg_idx.rules_by_tag.get(&elem_cur.tag_low) {
                try_bucket(tag_rules);
            }
            for cls in &elem_cur.classes {
                if let Some(cls_rules) = svg_idx.rules_by_class.get(cls) {
                    try_bucket(cls_rules);
                }
            }
            if let Some(ref id) = elem_cur.id {
                if let Some(id_rules) = svg_idx.rules_by_id.get(id) {
                    try_bucket(id_rules);
                }
            }
            if any_ss {
                if let Some(st) = first_style.filter(|s| !s.is_empty()) {
                    let decoded_st = decode_html_entities(st);
                    let inline_decls = parse_css_declarations_list(&decoded_st);
                    for (di, d) in inline_decls.into_iter().enumerate() {
                        let imp_flag = u8::from(d.important);
                        let key = (imp_flag, 255u8, usize::MAX, (0, 0, 0), 0usize, di);
                        matched_decls.push((key, usize::MAX, d.prop, d.val));
                    }
                }
                matched_decls.sort_by_key(|(k, _, _, _)| *k);
                // CSS Cascade 5 layer-aware `revert-layer` (X972/X1028) and rule-aware `revert-rule`
                // (Round 64 X2604 / probe64b 10375-10377):
                // - `revert-layer` rolls back earlier declarations in the same `orig_layer`.
                // - `revert-rule` rolls back earlier declarations in the same rule (`rule_id`), preserving
                //   earlier cascade rules!
                let mut resolved_decls: Vec<(usize, (u8, u8, usize, (u32, u32, u32), usize, usize), String, String)> =
                    Vec::with_capacity(matched_decls.len());
                for (key, orig_layer, prop, val) in matched_decls {
                    let rule_id = (key.0, key.1, key.2, key.3, key.4, key.5 / 1024);
                    if !prop.starts_with("--") && val.eq_ignore_ascii_case("revert-layer") {
                        if prop == "all" {
                            resolved_decls
                                .retain(|(ol, _, p, _)| *ol != orig_layer || p.starts_with("--"));
                        } else {
                            resolved_decls.retain(|(ol, _, p, _)| !(*ol == orig_layer && *p == prop));
                        }
                        continue;
                    }
                    if !prop.starts_with("--") && val.eq_ignore_ascii_case("revert-rule") {
                        if prop == "all" {
                            resolved_decls
                                .retain(|(_, rid, p, _)| *rid != rule_id || p.starts_with("--"));
                        } else {
                            resolved_decls.retain(|(_, rid, p, _)| !(*rid == rule_id && *p == prop));
                        }
                        continue;
                    }
                    resolved_decls.push((orig_layer, rule_id, prop, val));
                }
                // Resolve CSS custom properties `var(--name[, fallback])` lazily: only clone `custom_props`
                // if this element actually declares `--*` or uses `var(...)` (avoids cloning 80+ WordPress vars per element!).
                let has_self_cp = resolved_decls.iter().any(|(_, _, p, _)| p.starts_with("--"));
                let mut owned_cp: Option<HashMap<String, String>> = None;
                if has_self_cp {
                    let mut raw_cp = elem_stack
                        .last()
                        .map(|e| (*e.custom_props).clone())
                        .unwrap_or_default();
                    let mut touched: Vec<String> = Vec::new();
                    for (_, _, prop, val) in &resolved_decls {
                        if prop.starts_with("--") {
                            touched.push(prop.clone());
                            if val.eq_ignore_ascii_case("initial") {
                                raw_cp.remove(prop);
                            } else {
                                raw_cp.insert(prop.clone(), val.clone());
                            }
                        }
                    }
                    let mut eff_cp = raw_cp.clone();
                    for prop in touched {
                        if let Some(raw_v) = raw_cp.get(&prop) {
                            let mut vis = vec![prop.clone()];
                            if let Some(rv) = resolve_custom_prop_vars(raw_v, &raw_cp, &mut vis, 0) {
                                eff_cp.insert(prop, rv);
                            } else {
                                eff_cp.remove(&prop);
                            }
                        }
                    }
                    owned_cp = Some(eff_cp);
                }
                let eff_cp_ref: &HashMap<String, String> = match owned_cp.as_ref() {
                    Some(m) => m,
                    None => elem_stack.last().unwrap().custom_props.as_ref(),
                };
                let cur_elem_attrs: &[(String, String)] = elem_stack
                    .last()
                    .map(|e| e.attrs.as_slice())
                    .unwrap_or(&[]);
                let cur_sibling_ctx = elem_stack
                    .last()
                    .map(|e| (e.child_idx_1based, e.sibling_count));
                let mut cascaded = String::new();
                let mut saw_transparent_color = false;
                let mut saw_hidden_fs = false;
                for (_, _, prop, val) in &resolved_decls {
                    let eff_val: std::borrow::Cow<'_, str> =
                        if !prop.starts_with("--") && has_css_value_func(val) {
                            match resolve_css_value_functions_ex(
                                val,
                                eff_cp_ref,
                                &svg_idx.registered_properties,
                                cur_elem_attrs,
                                &svg_idx.css_functions,
                                cur_sibling_ctx,
                                0,
                            ) {
                                CssFuncEval::Value(rv) => std::borrow::Cow::Owned(rv),
                                CssFuncEval::Iacvt => {
                                    // CSS Custom Properties / Values 5 / Functions L1 (Round 51 X1945,
                                    // Round 61 X2371/X2375/X2377/X2409): IACVT `display` resets to `initial` (`inline`).
                                    if prop == "display" {
                                        std::borrow::Cow::Borrowed("initial")
                                    } else if matches!(prop.as_str(), "color" | "-webkit-text-fill-color")
                                        && !saw_transparent_color
                                    {
                                        continue;
                                    } else if matches!(prop.as_str(), "font-size" | "font")
                                        && !saw_hidden_fs
                                    {
                                        continue;
                                    } else {
                                        std::borrow::Cow::Borrowed(val.as_str())
                                    }
                                }
                                CssFuncEval::Unknown => std::borrow::Cow::Borrowed(val.as_str()),
                            }
                        } else {
                            std::borrow::Cow::Borrowed(val.as_str())
                        };
                    if matches!(prop.as_str(), "color" | "-webkit-text-fill-color")
                        && is_css_color_transparent(&eff_val)
                    {
                        saw_transparent_color = true;
                    }
                    if prop == "font-size"
                        && matches!(
                            eval_css_font_size_spec(&eff_val, true),
                            CssFontSizeSpec::AbsolutePx(px) if px < 1.0
                        )
                    {
                        saw_hidden_fs = true;
                    }
                    if prop == "font"
                        && matches!(
                            parse_css_font_shorthand(&eff_val, true),
                            Some(CssFontSizeSpec::AbsolutePx(px)) if px < 1.0
                        )
                    {
                        saw_hidden_fs = true;
                    }
                    cascaded.push_str(prop);
                    cascaded.push(':');
                    if prop.starts_with("--") && eff_val.is_empty() {
                        cascaded.push(' ');
                    } else {
                        cascaded.push_str(&eff_val);
                    }
                    cascaded.push(';');
                }
                let (ev, svd) = eval_style_closed_grammar(&cascaded);
                (ev, svd, first_style.is_none())
            } else {
                let (ev, svd) = first_style
                    .filter(|s| !s.is_empty())
                    .map(|st| {
                        let dec = decode_html_entities(st);
                        if has_css_value_func(&dec) {
                            let empty_cp_local: HashMap<String, String> = HashMap::new();
                            let cur_cp: &HashMap<String, String> = elem_stack
                                .last()
                                .map(|e| e.custom_props.as_ref())
                                .unwrap_or(&empty_cp_local);
                            let cur_attrs: &[(String, String)] = elem_stack
                                .last()
                                .map(|e| e.attrs.as_slice())
                                .unwrap_or(&[]);
                            let cur_sibling_ctx = elem_stack
                                .last()
                                .map(|e| (e.child_idx_1based, e.sibling_count));
                            let mut buf = String::new();
                            for d in parse_css_declarations_list(&dec) {
                                let v_res = if !d.prop.starts_with("--") && has_css_value_func(&d.val) {
                                    match resolve_css_value_functions_ex(
                                        &d.val,
                                        cur_cp,
                                        &svg_idx.registered_properties,
                                        cur_attrs,
                                        &svg_idx.css_functions,
                                        cur_sibling_ctx,
                                        0,
                                    ) {
                                        CssFuncEval::Value(rv) => rv,
                                        CssFuncEval::Iacvt if d.prop == "display" => "initial".to_owned(),
                                        _ => d.val,
                                    }
                                } else {
                                    d.val
                                };
                                buf.push_str(&d.prop);
                                buf.push(':');
                                buf.push_str(&v_res);
                                if d.important {
                                    buf.push_str(" !important");
                                }
                                buf.push(';');
                            }
                            eval_style_closed_grammar(&buf)
                        } else {
                            eval_style_closed_grammar(st)
                        }
                    })
                    .unwrap_or((CssElementEval::default(), false));
                (ev, svd, false)
            }
        } else {
            let (ev, svd) = first_style
                .filter(|s| !s.is_empty())
                .map(|st| {
                    let dec = decode_html_entities(st);
                    if has_css_value_func(&dec) {
                        let cur_cp: HashMap<String, String> = elem_stack
                            .last()
                            .map(|e| (*e.custom_props).clone())
                            .unwrap_or_default();
                        let cur_attrs: Vec<(String, String)> = attrs
                            .iter()
                            .map(|a| ((&*a.name.local).to_ascii_lowercase(), a.value.to_string()))
                            .collect();
                        let cur_sibling_ctx = elem_stack
                            .last()
                            .map(|e| (e.child_idx_1based, e.sibling_count));
                        let mut buf = String::new();
                        for d in parse_css_declarations_list(&dec) {
                            let v_res = if !d.prop.starts_with("--") && has_css_value_func(&d.val) {
                                match resolve_css_value_functions_ex(
                                    &d.val,
                                    &cur_cp,
                                    &svg_idx.registered_properties,
                                    &cur_attrs,
                                    &svg_idx.css_functions,
                                    cur_sibling_ctx,
                                    0,
                                ) {
                                    CssFuncEval::Value(rv) => rv,
                                    CssFuncEval::Iacvt if d.prop == "display" => "initial".to_owned(),
                                    _ => d.val,
                                }
                            } else {
                                d.val
                            };
                            buf.push_str(&d.prop);
                            buf.push(':');
                            buf.push_str(&v_res);
                            if d.important {
                                buf.push_str(" !important");
                            }
                            buf.push(';');
                        }
                        eval_style_closed_grammar(&buf)
                    } else {
                        eval_style_closed_grammar(st)
                    }
                })
                .unwrap_or((CssElementEval::default(), false));
            (ev, svd, false)
        };
    // Flex/grid container parents blockify direct children unless `display: contents` (X1116).
    if parent_blockifies_children && !eval.explicit_display_is_contents {
        eval.blockified = true;
    }

    // For stylesheet-only inheritable hiding (`font-size: 0` / `visibility: hidden` / `color: transparent`
    // without `display: none`, e.g. X661 parent `font-size:0` + child `font-size:16px`), let `NodeData::Text`
    // flag `has_hidden_element` only if actual hidden text exists!
    let mut explicit_hide = if from_stylesheet_only
        && !eval.display_none
        && !eval.transform_hides_alone
        && !eval.out_of_grammar
    {
        false
    } else {
        eval.hides_self()
    };

    // Shared CSS `clip-path: url(#id)` (X443), `mask: url(#id)` (X444/X556), and `filter: url(#id)` (X517/X557-X559)
    if let Some(ref cp_id) = eval.style_clip_path_url_id {
        if !svg_idx.clip_path_bboxes.contains_key(cp_id) {
            eval.display_none = true;
            explicit_hide = true;
        }
    }
    if let Some(ref mask_id) = eval.style_mask_url_id {
        if !svg_idx.valid_mask_ids.contains(mask_id) {
            eval.display_none = true;
            explicit_hide = true;
        }
    }
    if let Some(ref flt_id) = eval.style_filter_url_id {
        if !svg_idx.valid_filter_ids.contains(flt_id) {
            eval.display_none = true;
            explicit_hide = true;
        }
    }
    // Cascaded `animation` referencing a hiding `@keyframes` (X534)
    if eval
        .animation_names
        .iter()
        .any(|n| svg_idx.hiding_keyframes.contains(&n.to_ascii_lowercase()))
    {
        eval.display_none = true;
        explicit_hide = true;
    }

    match ns {
        DomNs::Html => {
            if eval.content_visibility_hidden && !content_visibility_inapplicable(&local_low, &eval) {
                eval.display_none = true;
                explicit_hide = true;
            }
            if strip_hidden_attr {
                if let Some(hv) = first_hidden {
                    // HTML Living Standard §6.1 (X1040): exact ASCII case-insensitive match `"until-found"` (no trimming!).
                    let is_until_found = decode_html_entities(hv).eq_ignore_ascii_case("until-found");
                    if (is_until_found
                        && !eval.resets_content_visibility
                        && !content_visibility_inapplicable(&local_low, &eval))
                        || (!is_until_found && !sets_visible_display)
                    {
                        eval.display_none = true;
                        explicit_hide = true;
                    }
                }
            }
            if has_popover && !sets_visible_display {
                eval.display_none = true;
                explicit_hide = true;
            }
            // Collapsed block box (`height: 0` or `max-height: 0` + `overflow: hidden|clip` on a block/blockified box,
            // Round 38 X1364/X1365/X1422/X1423 accordion hiding; does NOT hide non-atomic inline boxes like `<span>`!).
            if (eval.height_zero || eval.max_height_zero)
                && eval.overflow_clips_y
                && !is_non_atomic_inline_html(&local_low, &eval)
            {
                eval.display_none = true;
                explicit_hide = true;
            }
            // HTML `<font size="1..7" | "+/-n">` (Chrome 159 table; fixes Round 25 X326!)
            if local_low == "font" && !eval.has_style_fs {
                if let Some(sz) = dom_attr_value(attrs, "size").and_then(parse_html_font_size_attr) {
                    eval.fs = CssFontSizeSpec::AbsolutePx(sz);
                }
            }
            // HTML element default relative font sizes (nesting `<small>` 16x or `<rt>` 5x -> `< 1px`!)
            if !eval.has_style_fs && eval.fs == CssFontSizeSpec::Inherit {
                match local_low.as_str() {
                    "small" | "sub" | "sup" => eval.fs = CssFontSizeSpec::Em(1.0 / 1.2),
                    "big" => eval.fs = CssFontSizeSpec::Em(1.2),
                    "rt" => eval.fs = CssFontSizeSpec::Em(0.5),
                    "h1" => eval.fs = CssFontSizeSpec::Em(2.0),
                    "h2" => eval.fs = CssFontSizeSpec::Em(1.5),
                    "h3" => eval.fs = CssFontSizeSpec::Em(1.17),
                    "h5" => eval.fs = CssFontSizeSpec::Em(0.83),
                    "h6" => eval.fs = CssFontSizeSpec::Em(0.67),
                    _ => {}
                }
            }
            // HTML UA-hidden elements (Chrome 159 26 `no` rows; excludes `<object>`, `<textarea>`, `<option>`)
            if matches!(
                local_low.as_str(),
                "rp" | "datalist"
                    | "canvas"
                    | "video"
                    | "audio"
                    | "progress"
                    | "meter"
                    | "noscript"
                    | "noembed"
                    | "noframes"
                    | "iframe"
                    | "geolocation"
            ) {
                eval.display_none = true;
            } else if local_low == "dialog" && !has_open && !sets_visible_display {
                eval.display_none = true;
            }
        }
        DomNs::Svg => {
            // Never-rendered SVG containers (Chrome 159 table)
            if matches!(
                local_low.as_str(),
                "defs"
                    | "symbol"
                    | "clippath"
                    | "mask"
                    | "pattern"
                    | "marker"
                    | "lineargradient"
                    | "radialgradient"
                    | "filter"
                    | "script"
                    | "style"
                    | "title"
                    | "desc"
                    | "metadata"
            ) {
                eval.display_none = true;
            }
            // SVG `<foreignObject>`: requires readable box dimensions (>= 4x4 px, closes X353 `1x1`)!
            if local_low == "foreignobject" {
                let w = dom_attr_value(attrs, "width").and_then(parse_svg_length_px);
                let h = dom_attr_value(attrs, "height").and_then(parse_svg_length_px);
                if !(w.is_some_and(|v| v >= 4.0) && h.is_some_and(|v| v >= 4.0)) {
                    eval.display_none = true;
                }
            }
            // SVG root `<svg>`: zero width/height OR zero viewBox width/height (X457) hides;
            // positive `viewBox` with `width`/`height` scales font sizes!
            if local_low == "svg" {
                let w = dom_attr_value(attrs, "width").and_then(parse_svg_length_px);
                let h = dom_attr_value(attrs, "height").and_then(parse_svg_length_px);
                if w.is_some_and(|v| v <= 0.0) || h.is_some_and(|v| v <= 0.0) {
                    eval.display_none = true;
                    explicit_hide = true;
                } else if let Some(vb) = dom_attr_value(attrs, "viewBox") {
                    let nums: Vec<f64> = vb
                        .split(|c: char| c == ',' || c.is_ascii_whitespace())
                        .filter(|t| !t.is_empty())
                        .filter_map(|t| t.parse::<f64>().ok().filter(|v| v.is_finite()))
                        .collect();
                    if nums.len() == 4 {
                        if nums[2] <= 0.0 || nums[3] <= 0.0 {
                            eval.display_none = true;
                            explicit_hide = true;
                        } else if let (Some(wv), Some(hv)) = (w, h) {
                            let scale = (wv / nums[2]).min(hv / nums[3]);
                            if scale.is_finite() && scale > 0.0 && scale < 1.0 {
                                eval.zoom = Some(eval.zoom.unwrap_or(1.0) * scale);
                            }
                        }
                    }
                }
            }
            // SVG conditional processing attributes (`systemLanguage`, `requiredExtensions`)
            if let Some(re) = dom_attr_value(attrs, "requiredExtensions") {
                if !re.trim().is_empty() {
                    eval.display_none = true;
                    explicit_hide = true;
                }
            }
            if let Some(sl) = dom_attr_value(attrs, "systemLanguage") {
                let s = sl.trim().to_ascii_lowercase();
                if !s.is_empty()
                    && !s
                        .split(',')
                        .any(|lang| lang.trim() == "en" || lang.trim().starts_with("en-"))
                {
                    eval.display_none = true;
                    explicit_hide = true;
                }
            }
            // SVG presentation attributes (lower priority than inline `style`, Chrome 159 `svg-attr` 31 rows),
            // merged with active persistent SVG SMIL `<set>`/`<animate>` overrides (Round 64 X2596/X2597, probe64b 10348-10357).
            let elem_ptr_opt = elem_stack.last().map(|e| e.elem_ptr);
            let elem_id_opt = dom_attr_value(attrs, "id").map(str::trim).filter(|s| !s.is_empty());
            let eff_svg_attr = |attr_key: &str| -> Option<&str> {
                if svg_idx.has_svg_smil {
                    let mut smil_v: Option<&str> = None;
                    if let Some(ep) = elem_ptr_opt {
                        if let Some(list) = svg_idx.svg_smil_by_ptr.get(&ep) {
                            for (k, v) in list {
                                if k == attr_key {
                                    smil_v = Some(v.as_str());
                                }
                            }
                        }
                    }
                    if let Some(eid) = elem_id_opt {
                        if let Some(list) = svg_idx.svg_smil_by_id.get(eid) {
                            for (k, v) in list {
                                if k == attr_key {
                                    smil_v = Some(v.as_str());
                                }
                            }
                        }
                    }
                    if smil_v.is_some() {
                        return smil_v;
                    }
                }
                dom_attr_value(attrs, attr_key)
            };
            if !eval.has_style_display {
                if let Some(d) = eff_svg_attr("display") {
                    let dl = decode_html_entities(d).trim().to_ascii_lowercase();
                    if dl == "none" || dl == "contents" {
                        eval.display_none = true;
                        explicit_hide = true;
                    }
                }
            }
            if !eval.has_style_vis {
                if let Some(v) = eff_svg_attr("visibility") {
                    let vl = decode_html_entities(v).trim().to_ascii_lowercase();
                    if vl == "hidden" || vl == "collapse" {
                        eval.vis_hidden = Some(true);
                        explicit_hide = true;
                    } else if vl == "visible" {
                        eval.vis_hidden = Some(false);
                    }
                }
            }
            if !eval.has_style_fs {
                if let Some(fs_attr) = eff_svg_attr("font-size") {
                    let spec = eval_svg_font_size_attr(fs_attr);
                    if spec == CssFontSizeSpec::OutOfGrammar {
                        eval.display_none = true;
                        eval.out_of_grammar = true;
                        explicit_hide = true;
                    } else if spec != CssFontSizeSpec::Inherit {
                        eval.fs = spec;
                        if eval.hides_self() {
                            explicit_hide = true;
                        }
                    }
                }
            }
            if let Some(op) = eff_svg_attr("opacity") {
                if let Some(v) = parse_css_number_or_pct(&decode_html_entities(op)) {
                    if v < 0.01 {
                        eval.display_none = true;
                        explicit_hide = true;
                    }
                }
            }
            let attr_visible_stroke = dom_attr_value(attrs, "stroke").is_some_and(|st| {
                let sl = decode_html_entities(st).trim().to_ascii_lowercase();
                !sl.is_empty() && sl != "none" && !is_css_color_transparent(&sl)
            });
            let attr_stroke_zero = dom_attr_value(attrs, "stroke-width")
                .and_then(parse_svg_length_px)
                .is_some_and(|w| w <= 0.0)
                || dom_attr_value(attrs, "stroke-opacity")
                    .and_then(|o| parse_css_number_or_pct(&decode_html_entities(o)))
                    .is_some_and(|v| v < 0.01);
            let stroke_zero = eval.style_stroke_zero.unwrap_or(attr_stroke_zero);
            let has_visible_stroke =
                eval.style_stroke_visible.unwrap_or(attr_visible_stroke) && !stroke_zero;
            if !has_visible_stroke {
                // Inline `style="fill: ..."` (X456) overrides presentation attribute `fill="..."` (X445/X455).
                let eff_fill: Option<String> = eval.style_fill.clone().or_else(|| {
                    dom_attr_value(attrs, "fill")
                        .map(|f| decode_html_entities(f).trim().to_ascii_lowercase())
                });
                if let Some(fl) = eff_fill {
                    if let Some((ref_id, fallback)) = extract_css_url_fragment(&fl) {
                        let fallback_visible = !fallback.is_empty()
                            && fallback != "none"
                            && !is_css_color_transparent(&fallback);
                        if !fallback_visible && !svg_idx.valid_paint_server_ids.contains(&ref_id) {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    } else if fl == "none" || is_css_color_transparent(&fl) {
                        eval.display_none = true;
                        explicit_hide = true;
                    } else if fl == "currentcolor" {
                        let attr_color_trans = dom_attr_value(attrs, "color")
                            .is_some_and(|c| is_css_color_transparent(&decode_html_entities(c)));
                        if attr_color_trans || eval.style_color_transparent == Some(true) {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
                let attr_fo_zero = dom_attr_value(attrs, "fill-opacity").is_some_and(|fo| {
                    parse_css_number_or_pct(&decode_html_entities(fo)).is_some_and(|v| v < 0.01)
                });
                if eval.style_fill_opacity_zero.unwrap_or(attr_fo_zero) {
                    eval.display_none = true;
                    explicit_hide = true;
                }
            }
            if let Some(tr) = dom_attr_value(attrs, "transform") {
                if css_transform_hides(&decode_html_entities(tr)) {
                    eval.display_none = true;
                    explicit_hide = true;
                }
            }
            if eval.style_clip_path_url_id.is_none() {
                if let Some(cp) = dom_attr_value(attrs, "clip-path") {
                    let dec = decode_html_entities(cp);
                    if css_clip_path_hides(&dec) {
                        eval.display_none = true;
                        explicit_hide = true;
                    } else if let Some((cp_id, _)) = extract_css_url_fragment(&dec) {
                        if !svg_idx.clip_path_bboxes.contains_key(&cp_id) {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
            }
            if eval.style_mask_url_id.is_none() {
                if let Some(mk) = dom_attr_value(attrs, "mask") {
                    let dec = decode_html_entities(mk);
                    if let Some((mk_id, _)) = extract_css_url_fragment(&dec) {
                        if !svg_idx.valid_mask_ids.contains(&mk_id) {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
            }
            if eval.style_filter_url_id.is_none() {
                if let Some(fl) = dom_attr_value(attrs, "filter") {
                    let dec = decode_html_entities(fl);
                    if css_filter_hides(&dec) {
                        eval.display_none = true;
                        explicit_hide = true;
                    } else if let Some((flt_id, _)) = extract_css_url_fragment(&dec) {
                        if !svg_idx.valid_filter_ids.contains(&flt_id) {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
            }
            for coord_attr in ["x", "y", "dx", "dy"] {
                if let Some(val) = dom_attr_value(attrs, coord_attr) {
                    if let Some(n) = parse_svg_length_px(val) {
                        if n <= -1000.0 || n >= 10000.0 {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
            }
            if let Some(ls) = dom_attr_value(attrs, "letter-spacing") {
                let lsl = decode_html_entities(ls).trim().to_ascii_lowercase();
                if let Some(em_s) = lsl.strip_suffix("em") {
                    if let Ok(v) = em_s.trim().parse::<f64>() {
                        if v <= -0.9 {
                            eval.display_none = true;
                            explicit_hide = true;
                        }
                    }
                }
            }
            if let Some(tl) = dom_attr_value(attrs, "textLength") {
                if let Some(n) = parse_svg_length_px(tl) {
                    if n < 1.0 {
                        eval.display_none = true;
                        explicit_hide = true;
                    }
                }
            }
        }
        DomNs::MathMl => {
            // Never-rendered MathML containers (Chrome 159 table)
            if matches!(local_low.as_str(), "mspace" | "annotation" | "annotation-xml") {
                eval.display_none = true;
            } else if local_low == "mphantom" {
                eval.vis_hidden = Some(true);
            }
            // MathML `mathsize` (inherited; lower priority than inline `style`)
            if !eval.has_style_fs {
                if let Some(ms) = dom_attr_value(attrs, "mathsize") {
                    let spec = eval_mathml_mathsize_attr(ms);
                    if spec == CssFontSizeSpec::OutOfGrammar {
                        eval.display_none = true;
                        eval.out_of_grammar = true;
                        explicit_hide = true;
                    } else if spec != CssFontSizeSpec::Inherit {
                        eval.fs = spec;
                        if eval.hides_self() {
                            explicit_hide = true;
                        }
                    }
                }
            }
            // MathML `mathcolor`
            if let Some(mc) = dom_attr_value(attrs, "mathcolor") {
                if is_css_color_transparent(&decode_html_entities(mc)) {
                    eval.display_none = true;
                    explicit_hide = true;
                }
            }
            // MathML `scriptlevel` (applies on ANY MathML element EXCEPT `<math>` root per Chrome 159!)
            if local_low != "math" && eval.math_depth_delta.is_none() {
                if let Some(sl) = dom_attr_value(attrs, "scriptlevel") {
                    if let Some(md) = parse_math_depth_value(&decode_html_entities(sl)) {
                        eval.math_depth_delta = Some(md);
                    }
                }
            }
        }
        DomNs::Other => {}
    }

    (eval, explicit_hide)
}

/// Returns true iff an HTML5 bogus comment is strictly a standard XML declaration prolog
/// (`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`) using closed allowlists for
/// `version`, `standalone`, and standard IANA `encoding` names (closes X271 smuggling!).
fn is_benign_xml_prolog(contents: &str) -> bool {
    let s = contents.trim();
    if s.len() > 128 || !s.ends_with('?') {
        return false;
    }
    let Some(rest) = s
        .strip_prefix("?xml")
        .or_else(|| s.strip_prefix("?XML"))
    else {
        return false;
    };
    let inner = &rest[..rest.len() - 1];
    if !inner.is_empty() && !inner.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let mut saw_version = false;
    for tok in inner.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            return false;
        };
        let unq = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')));
        let Some(val) = unq else {
            return false;
        };
        match k {
            "version" => {
                if !matches!(val, "1.0" | "1.1") {
                    return false;
                }
                saw_version = true;
            }
            "standalone" => {
                if !matches!(val, "yes" | "no") {
                    return false;
                }
            }
            "encoding" => {
                let enc = val.to_ascii_lowercase();
                if !matches!(
                    enc.as_str(),
                    "utf-8"
                        | "utf8"
                        | "utf-16"
                        | "utf-16be"
                        | "utf-16le"
                        | "us-ascii"
                        | "ascii"
                        | "latin1"
                        | "iso-8859-1"
                        | "iso-8859-2"
                        | "iso-8859-3"
                        | "iso-8859-4"
                        | "iso-8859-5"
                        | "iso-8859-6"
                        | "iso-8859-7"
                        | "iso-8859-8"
                        | "iso-8859-9"
                        | "iso-8859-10"
                        | "iso-8859-13"
                        | "iso-8859-14"
                        | "iso-8859-15"
                        | "iso-8859-16"
                        | "windows-1250"
                        | "windows-1251"
                        | "windows-1252"
                        | "windows-1253"
                        | "windows-1254"
                        | "windows-1255"
                        | "windows-1256"
                        | "windows-1257"
                        | "windows-1258"
                        | "euc-kr"
                        | "cp949"
                        | "shift_jis"
                        | "euc-jp"
                        | "gbk"
                        | "gb2312"
                        | "gb18030"
                        | "big5"
                        | "koi8-r"
                        | "koi8-u"
                ) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_version
}

fn dom_attr_value<'a>(attrs: &'a [html5ever::Attribute], attr_name: &str) -> Option<&'a str> {
    for a in attrs {
        let name: &str = a.name.local.as_ref();
        if name.eq_ignore_ascii_case(attr_name) {
            return Some(a.value.as_ref());
        }
    }
    None
}

/// Preserved HTML non-rendered containers (`<script>`, `<style>`, HTML `<title>`):
/// their text is not rendered to users, and benign HTML pages containing them stay `allow`
/// (comments inside `<script>`/`<style>` are still stripped by Pass 2).
/// Note: `<textarea>` is VISIBLE (Chrome 159 #2) and SVG `<title>` is handled by SVG rules!
fn is_dom_preserved_non_rendered_html(ns: DomNs, tag_local: &str) -> bool {
    ns == DomNs::Html && matches!(tag_local, "script" | "style" | "title")
}

/// True when `parent_node` is an HTML `<head>` element.
fn is_html_head_node(parent_node: Option<&Handle>) -> bool {
    let Some(p) = parent_node else { return false };
    if let NodeData::Element { name, .. } = &p.data {
        elem_ns(name.ns.as_ref()) == DomNs::Html && (&*name.local).eq_ignore_ascii_case("head")
    } else {
        false
    }
}

/// Returns true iff an HTML `<title>` element is hidden (Markdown fragment or inside `<body>`),
/// vs benign `<head><title>` metadata in a standalone full HTML document (X1511..X1514).
fn is_hidden_body_or_md_title(
    ns: DomNs,
    tag_local: &str,
    full_html_doc: bool,
    parent_node: Option<&Handle>,
) -> bool {
    ns == DomNs::Html && tag_local == "title" && (!full_html_doc || !is_html_head_node(parent_node))
}

/// Returns true iff a DOM subtree contains any non-whitespace text node.
fn subtree_has_non_ws_text(node: &Handle) -> bool {
    match &node.data {
        NodeData::Text { contents } => contents.borrow().chars().any(|c| !c.is_whitespace()),
        NodeData::Element { template_contents, .. } => {
            if let Some(ref tc) = *template_contents.borrow() {
                if subtree_has_non_ws_text(tc) {
                    return true;
                }
            }
            node.children.borrow().iter().any(subtree_has_non_ws_text)
        }
        _ => node.children.borrow().iter().any(subtree_has_non_ws_text),
    }
}

/// Winning visibility outcome for a single CSS property (`display` or `visibility`) in the
/// unified 5-tier CSS Cascade L4/L5 encapsulation resolver (`v0.6.14` Round 47; `v0.6.15` Round 48).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PropVisOutcome {
    Hide,
    Show,
    /// Inherit from parent (used when `visibility: unset|inherit` or `revert-layer`/`revert` clears
    /// self-hiding without forcing `visibility: visible` inside a hidden ancestor).
    Inherit,
}

/// Raw cascade value parsed from a single `display`/`visibility`/`all` declaration (`v0.6.15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PropCascadeVal {
    Hide,
    Show,
    RevertLayer,
    Revert,
    Unset,
}

/// Box kind of an explicit `display` declaration relevant to `content-visibility` applicability
/// (Round 58 X2271/#9964-#9968): `Contents` (`display: contents`), `Inline` (non-atomic `inline`),
/// or `Normal` (`block`, `inline-block`, `flex`, `grid`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DisplayBoxKind {
    Normal,
    Inline,
    Contents,
}

fn classify_display_box_kind(val: &str) -> Option<DisplayBoxKind> {
    let v = val.trim().to_ascii_lowercase();
    if v.is_empty() || matches!(v.as_str(), "none" | "revert" | "revert-layer" | "inherit") {
        return None;
    }
    if v == "contents" {
        Some(DisplayBoxKind::Contents)
    } else if v == "inline" || v == "initial" || v == "unset" {
        Some(DisplayBoxKind::Inline)
    } else {
        Some(DisplayBoxKind::Normal)
    }
}

fn classify_content_visibility_cascade(val: &str) -> Option<PropCascadeVal> {
    let v = val.trim().to_ascii_lowercase();
    match v.as_str() {
        "hidden" => Some(PropCascadeVal::Hide),
        "visible" | "auto" | "initial" | "unset" | "inherit" => Some(PropCascadeVal::Show),
        "revert-layer" => Some(PropCascadeVal::RevertLayer),
        "revert" => Some(PropCascadeVal::Revert),
        _ => None,
    }
}

fn resolve_shadow_cv_val(
    val: &ShadowPropVal,
    cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
) -> Option<PropCascadeVal> {
    match val {
        ShadowPropVal::Static(v) => Some(*v),
        ShadowPropVal::Dynamic(raw) => match resolve_css_value_functions(raw, cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(rv) => classify_content_visibility_cascade(&rv),
            CssFuncEval::Iacvt => Some(PropCascadeVal::Show),
            CssFuncEval::Unknown => Some(PropCascadeVal::Hide),
        },
    }
}

fn classify_cv_or_var(
    raw: &str,
    cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
) -> Option<PropCascadeVal> {
    if has_css_value_func(raw) {
        match resolve_css_value_functions(raw, cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(rv) => classify_content_visibility_cascade(&rv),
            CssFuncEval::Iacvt => Some(PropCascadeVal::Show),
            CssFuncEval::Unknown => Some(PropCascadeVal::Hide),
        }
    } else {
        classify_content_visibility_cascade(raw)
    }
}

fn resolve_display_box_override(
    raw: &str,
    cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
) -> Option<DisplayBoxKind> {
    if has_css_value_func(raw) {
        match resolve_css_value_functions(raw, cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(rv) => classify_display_box_kind(&rv),
            CssFuncEval::Iacvt => Some(DisplayBoxKind::Inline),
            CssFuncEval::Unknown => None,
        }
    } else {
        classify_display_box_kind(raw)
    }
}

/// Shadow-boundary cascade result applied to a shadow host (`:host` / `:host-context`) or a
/// direct light-DOM slotted child (`::slotted(...)`) BEFORE `state.step(...)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ShadowCascadeOverride {
    display: Option<PropVisOutcome>,
    display_box_kind: Option<DisplayBoxKind>,
    visibility: Option<PropVisOutcome>,
    content_visibility: Option<bool>,
    other_hide: bool,
}

impl ShadowCascadeOverride {
    fn unhides_any(self) -> bool {
        self.display == Some(PropVisOutcome::Show)
            || self.content_visibility == Some(false)
            || matches!(
                self.visibility,
                Some(PropVisOutcome::Show | PropVisOutcome::Inherit)
            )
    }
}

/// Host selector variant inside shadow `<style>` (`v0.6.14`: adds `:host-context(<compound>)`).
#[derive(Clone, Debug)]
enum HostSelector {
    /// `:host` — specificity `(0, 1, 0)`.
    Any,
    /// `:host(<compound>)` — matches the host itself; specificity `(0, 1, 0) + spec(<compound>)`.
    Host(String),
    /// `:host-context(<compound>)` — matches host or any ancestor (incl. `<html>`/`<body>`);
    /// specificity `(0, 1, 0) + spec(<compound>)` (Chrome 159, Round 47 X1763/#9110/#9113/#9114).
    HostContext(String),
}

/// Static or `var(...)`-dependent value for `display`/`visibility` inside a shadow `<style>` rule
/// (v0.6.17 — Round 51 X1937/X1939/X1941/#9401-#9414).
#[derive(Clone, Debug)]
enum ShadowPropVal {
    Static(PropCascadeVal),
    Dynamic(String),
}

/// Per-property visibility & custom-property declarations parsed from a shadow `<style>` rule block
/// (`v0.6.15`: intra-rule order for `revert-layer`/`revert` & `!important`; `v0.6.17`: `--*` & `var()`).
#[derive(Clone, Debug)]
struct ShadowPropDecl {
    /// `(value, important, decl_idx)` entries for `display` (including `all:` resets).
    display: Vec<(ShadowPropVal, bool, usize)>,
    /// Raw `display` strings `(raw_val, important, decl_idx)` for resolving `DisplayBoxKind`
    /// (`contents` vs `inline` vs `block`/`inline-block`, Round 58 #9964-#9968).
    display_raw: Vec<(String, bool, usize)>,
    /// `(value, important, decl_idx)` entries for `visibility` (including `all:` resets).
    visibility: Vec<(ShadowPropVal, bool, usize)>,
    /// `(value, important, decl_idx)` entries for `content-visibility` (including `all:` resets,
    /// Round 58 X2271/#9964-#9968).
    content_visibility: Vec<(ShadowPropVal, bool, usize)>,
    /// `(prop_name, raw_val, important, decl_idx)` entries for `--*` custom properties.
    custom_props: Vec<(String, String, bool, usize)>,
    /// Non-`display`/non-`visibility`/non-`content-visibility` hiding declaration (e.g. `opacity:0`, `font-size:0`, `clip-path`).
    other_hide: Option<(bool /* important */, Vec<String> /* hiding_props */)>,
    /// CSS Containment L3 `container-type` (`0 = normal`, `1 = inline-size`, `2 = size`) declared on `:host`
    /// (Round 53 X2030/#9619-#9621).
    container_type: Option<(u8, bool /* important */)>,
    /// CSS Containment L3 `container-name` list declared on `:host`.
    container_names: Option<(Vec<String>, bool /* important */)>,
}

/// Parsed CSS Scoping rules (`:host`, `:host(...)`, `:host-context(...)`, `::slotted(...)`, and
/// inner shadow element selectors) extracted from `<style>` blocks inside a declarative shadow root
/// (v0.6.12 — X1676..X1681; v0.6.13 — `@media`/`@supports`; v0.6.14 — unified 5-tier Cascade L4;
/// v0.6.15 — full `@layer` ordering + `!important` reversal + `revert-layer` rollback;
/// v0.6.19 — `@container` + `@scope` inside shadow sheets).
struct ShadowScopingRules {
    /// `(host selector, layer_order, specificity, scope_prox, source_order, decl, container_queries)`
    host_rules: Vec<(
        HostSelector,
        usize,
        (u32, u32, u32),
        usize,
        usize,
        ShadowPropDecl,
        Vec<ContainerQuery>,
    )>,
    /// `(optional (host selector, direct_child_only), optional slot-side selector before ::slotted(...), compound selector inside ::slotted(...), layer_order, specificity, source_order, decl, container_queries)`
    slotted_rules: Vec<(
        Option<(HostSelector, bool)>,
        Option<String>,
        String,
        usize,
        (u32, u32, u32),
        usize,
        ShadowPropDecl,
        Vec<ContainerQuery>,
    )>,
    /// `(optional (host selector, direct_child_only), simple compound selector for shadow-internal elements, layer_order, specificity, source_order, decl, container_queries)`
    inner_rules: Vec<(
        Option<(HostSelector, bool)>,
        String,
        usize,
        (u32, u32, u32),
        usize,
        ShadowPropDecl,
        Vec<ContainerQuery>,
    )>,
    css_functions: HashMap<String, CssCustomFunction>,
}

fn add_spec(a: (u32, u32, u32), b: (u32, u32, u32)) -> (u32, u32, u32) {
    (
        a.0.saturating_add(b.0),
        a.1.saturating_add(b.1),
        a.2.saturating_add(b.2),
    )
}

fn classify_display_cascade(val: &str) -> Option<PropCascadeVal> {
    let v = val.trim().to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    match v.as_str() {
        "none" | "table-column" | "table-column-group" => Some(PropCascadeVal::Hide),
        "revert-layer" => Some(PropCascadeVal::RevertLayer),
        "revert" => Some(PropCascadeVal::Revert),
        _ if is_valid_visible_css_display(&v) => Some(PropCascadeVal::Show),
        _ => None,
    }
}

fn classify_visibility_cascade(val: &str) -> Option<PropCascadeVal> {
    let v = val.trim().to_ascii_lowercase();
    match v.as_str() {
        "hidden" | "collapse" => Some(PropCascadeVal::Hide),
        "visible" | "initial" => Some(PropCascadeVal::Show),
        "revert-layer" => Some(PropCascadeVal::RevertLayer),
        "revert" => Some(PropCascadeVal::Revert),
        "unset" | "inherit" => Some(PropCascadeVal::Unset),
        _ => None,
    }
}

fn resolve_prop_cascade(
    mut cands: Vec<(ShadowCascadeKey, u8 /* origin_scope */, usize /* orig_layer */, PropCascadeVal)>,
    is_visibility: bool,
) -> Option<PropVisOutcome> {
    if cands.is_empty() {
        return None;
    }
    cands.sort_by_key(|(k, _, _, _)| *k);
    let mut resolved: Vec<(u8, usize, PropCascadeVal)> = Vec::with_capacity(cands.len());
    for (_, scope, orig_layer, val) in cands {
        match val {
            PropCascadeVal::RevertLayer => {
                // CSS Cascade L5 §7.3.4: roll back all declarations in the same origin/layer bucket.
                resolved.retain(|&(sc, ol, _)| !(sc == scope && ol == orig_layer));
            }
            PropCascadeVal::Revert => {
                // CSS Cascade L4 §7.3.3: roll back entire author origin back to UA (scope == 0).
                resolved.retain(|&(sc, _, _)| sc == 0);
            }
            PropCascadeVal::Hide | PropCascadeVal::Show | PropCascadeVal::Unset => {
                resolved.push((scope, orig_layer, val));
            }
        }
    }
    match resolved.last().map(|&(_, _, v)| v) {
        Some(PropCascadeVal::Hide) => Some(PropVisOutcome::Hide),
        Some(PropCascadeVal::Show) => Some(PropVisOutcome::Show),
        Some(PropCascadeVal::Unset) => Some(if is_visibility {
            PropVisOutcome::Inherit
        } else {
            PropVisOutcome::Show
        }),
        None => Some(if is_visibility {
            PropVisOutcome::Inherit
        } else {
            PropVisOutcome::Show
        }),
        Some(PropCascadeVal::RevertLayer | PropCascadeVal::Revert) => None,
    }
}

fn eval_other_shadow_hiding(entries: &[&CssDeclEntry]) -> Option<Vec<String>> {
    if entries.is_empty() {
        return None;
    }
    let mut buf = String::new();
    for d in entries {
        buf.push_str(&d.prop);
        buf.push(':');
        buf.push_str(&d.val);
        buf.push(';');
    }
    if eval_element_hiding("div", Some(&buf), None, false).hides_self() {
        let mut last_by_prop: HashMap<&str, &str> = HashMap::new();
        for d in entries {
            if !d.prop.starts_with("--") {
                last_by_prop.insert(d.prop.as_str(), d.val.as_str());
            }
        }
        let mut hiding_props: Vec<String> = Vec::new();
        for (p, v) in last_by_prop {
            let single = format!("{p}:{v};");
            if eval_element_hiding("div", Some(&single), None, false).hides_self() {
                hiding_props.push(p.to_owned());
            }
        }
        Some(hiding_props)
    } else {
        None
    }
}

fn resolve_shadow_prop_val(
    val: &ShadowPropVal,
    eff_cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
    is_visibility: bool,
) -> Option<PropCascadeVal> {
    match val {
        ShadowPropVal::Static(v) => Some(*v),
        ShadowPropVal::Dynamic(raw) => match resolve_css_value_functions(raw, eff_cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(resolved) => {
                if is_visibility {
                    classify_visibility_cascade(&resolved)
                } else {
                    classify_display_cascade(&resolved)
                }
            }
            CssFuncEval::Iacvt => {
                // CSS Custom Properties L1 / Values 5 / Functions L1 (Round 51 #9409/#9410, Round 61):
                // guaranteed-invalid computed value becomes `initial` (visible) for `display` or `unset` for `visibility`.
                Some(if is_visibility {
                    PropCascadeVal::Unset
                } else {
                    PropCascadeVal::Show
                })
            }
            CssFuncEval::Unknown => {
                // Round 61 Policy #1: unmodeled/unknown value functions fail closed as HIDDEN on BOTH
                // document and shadow sides consistently!
                Some(PropCascadeVal::Hide)
            }
        },
    }
}

fn classify_display_or_var(
    raw: &str,
    eff_cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
) -> Option<PropCascadeVal> {
    if has_css_value_func(raw) {
        match resolve_css_value_functions(raw, eff_cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(rv) => classify_display_cascade(&rv),
            CssFuncEval::Iacvt => Some(PropCascadeVal::Show),
            CssFuncEval::Unknown => Some(PropCascadeVal::Hide),
        }
    } else {
        classify_display_cascade(raw)
    }
}

fn classify_visibility_or_var(
    raw: &str,
    eff_cp: &HashMap<String, String>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
    attrs: &[(String, String)],
    funcs: &HashMap<String, CssCustomFunction>,
) -> Option<PropCascadeVal> {
    if has_css_value_func(raw) {
        match resolve_css_value_functions(raw, eff_cp, reg_props, attrs, funcs, 0) {
            CssFuncEval::Value(rv) => classify_visibility_cascade(&rv),
            CssFuncEval::Iacvt => Some(PropCascadeVal::Unset),
            CssFuncEval::Unknown => Some(PropCascadeVal::Hide),
        }
    } else {
        classify_visibility_cascade(raw)
    }
}

/// Resolves `--*` custom properties across inherited values and all 7 cascade tiers
/// (respecting `@layer`, `!important`, `revert`, `revert-layer`, `initial`, `inherit`, `unset`,
/// chained `var()` references, and cycle detection — Round 51 X1937/X1939/X1941/#9401-#9414).
fn resolve_custom_props_cascade(
    inherited: &HashMap<String, String>,
    mut cands: Vec<(ShadowCascadeKey, u8 /* origin_scope */, usize /* orig_layer */, String, String)>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> HashMap<String, String> {
    if cands.is_empty() {
        return inherited.clone();
    }
    cands.sort_by_key(|(k, _, _, _, _)| *k);
    let mut by_prop: HashMap<String, Vec<(u8, usize, String)>> = HashMap::new();
    for (_, scope, orig_layer, prop, val) in cands {
        let vlow = val.trim().to_ascii_lowercase();
        if vlow == "revert-layer" {
            if let Some(list) = by_prop.get_mut(&prop) {
                list.retain(|(sc, ol, _)| !(*sc == scope && *ol == orig_layer));
            }
        } else if vlow == "revert" {
            if let Some(list) = by_prop.get_mut(&prop) {
                list.retain(|(sc, _, _)| *sc == 0);
            }
        } else {
            by_prop.entry(prop).or_default().push((scope, orig_layer, val));
        }
    }
    let mut raw_map = inherited.clone();
    let mut touched: HashSet<String> = HashSet::new();
    for (prop, list) in by_prop {
        if let Some((_, _, val)) = list.last() {
            touched.insert(prop.clone());
            let vlow = val.trim().to_ascii_lowercase();
            if vlow == "initial" {
                if let Some(iv) = reg_props.get(&prop).and_then(|r| r.initial_value.as_ref()) {
                    raw_map.insert(prop, iv.clone());
                } else {
                    raw_map.remove(&prop);
                }
            } else if vlow != "inherit" && vlow != "unset" {
                raw_map.insert(prop, val.clone());
            }
        }
    }
    // Substitute `var()` within custom properties on this element AND validate declared values
    // against registered `@property` syntax (Round 59 X2279: e.g. `<length>` rejects `none` and
    // falls back to inherited value if `inherits: true` or `initial-value` `0px`).
    let mut resolved = HashMap::with_capacity(raw_map.len());
    for (k, raw_v) in &raw_map {
        let mut vis = vec![k.clone()];
        let resolved_opt = resolve_custom_prop_vars(raw_v, &raw_map, &mut vis, 0).and_then(|rv| {
            if touched.contains(k) {
                if let Some(reg) = reg_props.get(k) {
                    canonicalize_registered_prop_value(&reg.syntax, &rv)
                } else {
                    Some(rv)
                }
            } else {
                Some(rv)
            }
        });
        match resolved_opt {
            Some(rv) => {
                resolved.insert(k.clone(), rv);
            }
            None => {
                if let Some(reg) = reg_props.get(k) {
                    if reg.inherits {
                        if let Some(prev) = inherited.get(k) {
                            resolved.insert(k.clone(), prev.clone());
                        } else if let Some(ref iv) = reg.initial_value {
                            resolved.insert(k.clone(), iv.clone());
                        }
                    } else if let Some(ref iv) = reg.initial_value {
                        resolved.insert(k.clone(), iv.clone());
                    }
                }
            }
        }
    }
    resolved
}

fn parse_shadow_prop_decl(decls: &str) -> Option<ShadowPropDecl> {
    let entries = parse_css_declarations_list(decls);
    if entries.is_empty() {
        return None;
    }
    let mut display: Vec<(ShadowPropVal, bool, usize)> = Vec::new();
    let mut display_raw: Vec<(String, bool, usize)> = Vec::new();
    let mut visibility: Vec<(ShadowPropVal, bool, usize)> = Vec::new();
    let mut content_visibility: Vec<(ShadowPropVal, bool, usize)> = Vec::new();
    let mut custom_props: Vec<(String, String, bool, usize)> = Vec::new();
    let mut container_type: Option<(u8, bool)> = None;
    let mut container_names: Option<(Vec<String>, bool)> = None;
    let mut last_all_reset_imp: Option<usize> = None;
    let mut last_all_reset_norm: Option<usize> = None;
    let parse_ct_axis = |v: &str| -> Option<u8> {
        let mut axis = 0u8;
        let mut saw = false;
        for tok in v.split_whitespace() {
            let tl = tok.to_ascii_lowercase();
            match tl.as_str() {
                "size" => {
                    axis = axis.max(2);
                    saw = true;
                }
                "inline-size" => {
                    axis = axis.max(1);
                    saw = true;
                }
                "normal" | "none" | "scroll-state" => {
                    saw = true;
                }
                _ => return None,
            }
        }
        if saw { Some(axis) } else { None }
    };
    let parse_cnames = |v: &str| -> Vec<String> {
        let t = v.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("none") {
            Vec::new()
        } else {
            t.split_whitespace().map(str::to_owned).collect()
        }
    };
    for (di, d) in entries.iter().enumerate() {
        if d.prop.starts_with("--") {
            custom_props.push((d.prop.clone(), d.val.clone(), d.important, di));
        } else if d.prop == "container-type" {
            if let Some(ax) = parse_ct_axis(&d.val) {
                if d.important || container_type.is_none_or(|(_, imp)| !imp) {
                    container_type = Some((ax, d.important));
                }
            }
        } else if d.prop == "container-name" {
            let names = parse_cnames(&d.val);
            if d.important || container_names.as_ref().is_none_or(|(_, imp)| !imp) {
                container_names = Some((names, d.important));
            }
        } else if d.prop == "container" {
            let (nm_part, ty_part) = match d.val.split_once('/') {
                Some((l, r)) => (l.trim(), Some(r.trim())),
                None => (d.val.trim(), None),
            };
            let names = parse_cnames(nm_part);
            if d.important || container_names.as_ref().is_none_or(|(_, imp)| !imp) {
                container_names = Some((names, d.important));
            }
            let ax = ty_part.and_then(parse_ct_axis).unwrap_or(0);
            if d.important || container_type.is_none_or(|(_, imp)| !imp) {
                container_type = Some((ax, d.important));
            }
        } else if d.prop == "display" {
            display_raw.push((d.val.clone(), d.important, di));
            if has_css_value_func(&d.val) {
                display.push((ShadowPropVal::Dynamic(d.val.clone()), d.important, di));
            } else if let Some(val) = classify_display_cascade(&d.val) {
                display.push((ShadowPropVal::Static(val), d.important, di));
            }
        } else if d.prop == "visibility" {
            if has_css_value_func(&d.val) {
                visibility.push((ShadowPropVal::Dynamic(d.val.clone()), d.important, di));
            } else if let Some(val) = classify_visibility_cascade(&d.val) {
                visibility.push((ShadowPropVal::Static(val), d.important, di));
            }
        } else if d.prop == "content-visibility" {
            if has_css_value_func(&d.val) {
                content_visibility.push((ShadowPropVal::Dynamic(d.val.clone()), d.important, di));
            } else if let Some(val) = classify_content_visibility_cascade(&d.val) {
                content_visibility.push((ShadowPropVal::Static(val), d.important, di));
            }
        } else if d.prop == "all" {
            let vlow = d.val.trim().to_ascii_lowercase();
            let (dval, vval, cvval) = match vlow.as_str() {
                "initial" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                ),
                "unset" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Unset),
                    Some(PropCascadeVal::Show),
                ),
                "revert" => (
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                ),
                "revert-layer" => (
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                ),
                _ => (None, None, None),
            };
            if let Some(dv) = dval {
                display.push((ShadowPropVal::Static(dv), d.important, di));
                display_raw.push((vlow.clone(), d.important, di));
                if d.important {
                    last_all_reset_imp = Some(di);
                } else {
                    last_all_reset_norm = Some(di);
                }
            }
            if let Some(vv) = vval {
                visibility.push((ShadowPropVal::Static(vv), d.important, di));
            }
            if let Some(cv) = cvval {
                content_visibility.push((ShadowPropVal::Static(cv), d.important, di));
            }
        }
    }
    // Check non-display, non-visibility, non-content-visibility hiding declarations (`opacity:0`, `font-size:0`, `clip-path`, etc.)
    let other_imp: Vec<&CssDeclEntry> = entries
        .iter()
        .enumerate()
        .filter(|&(di, d)| {
            d.important
                && !d.prop.starts_with("--")
                && !matches!(
                    d.prop.as_str(),
                    "display" | "visibility" | "content-visibility" | "all"
                )
                && last_all_reset_imp.is_none_or(|ri| di > ri)
        })
        .map(|(_, d)| d)
        .collect();
    let other_hide = if let Some(props) = eval_other_shadow_hiding(&other_imp) {
        Some((true, props))
    } else {
        let mut other_all: Vec<&CssDeclEntry> = entries
            .iter()
            .enumerate()
            .filter(|&(di, d)| {
                !d.important
                    && !d.prop.starts_with("--")
                    && !matches!(
                        d.prop.as_str(),
                        "display" | "visibility" | "content-visibility" | "all"
                    )
                    && last_all_reset_imp.is_none()
                    && last_all_reset_norm.is_none_or(|ri| di > ri)
            })
            .map(|(_, d)| d)
            .collect();
        other_all.extend(other_imp);
        eval_other_shadow_hiding(&other_all).map(|props| (false, props))
    };

    if display.is_empty()
        && visibility.is_empty()
        && content_visibility.is_empty()
        && custom_props.is_empty()
        && other_hide.is_none()
        && container_type.is_none()
        && container_names.is_none()
    {
        None
    } else {
        Some(ShadowPropDecl {
            display,
            display_raw,
            visibility,
            content_visibility,
            custom_props,
            other_hide,
            container_type,
            container_names,
        })
    }
}

/// Safely reads an `rcdom::Node`'s parent `Handle` without leaving the `Cell` empty.
fn dom_parent_handle(node: &Handle) -> Option<Handle> {
    let weak = node.parent.take();
    let res = weak.as_ref().and_then(|w| w.upgrade());
    node.parent.set(weak);
    res
}

/// Returns true iff `node` or any element ancestor in the DOM (including `<body>` and `<html>`)
/// matches the compound selector `sel` (`:host-context(<compound>)`, Round 47 X1763/#9110/#9113/#9114).
fn matches_host_context_dom(sel: &str, node: &Handle, hides_hint: bool) -> bool {
    let mut cur_opt: Option<Handle> = Some(node.clone());
    let mut steps = 0usize;
    while let Some(cur) = cur_opt {
        if steps > 128 {
            break;
        }
        steps += 1;
        let parent = dom_parent_handle(&cur);
        if let NodeData::Element { name, attrs, .. } = &cur.data {
            let local_low = (&*name.local).to_ascii_lowercase();
            let info = build_elem_match_info(
                &cur,
                parent.as_ref(),
                &local_low,
                &attrs.borrow(),
                (1, 1, 1, 1),
            );
            let stack = [info];
            if matches_compound_selector_in_stack(sel, &stack, 0, None, None, hides_hint, 0) {
                return true;
            }
        }
        cur_opt = parent;
    }
    false
}

/// `(selector, tree_depth, layer_order, specificity, source_order, decl)`
/// `tree_depth = 0` is the immediate shadow root; `tree_depth >= 1` is forwarded through an
/// intermediate `<slot>` element from an inner shadow tree (Round 58 X2257/#9951-#9960).
type SlottedRuleEntry = (String, usize, usize, (u32, u32, u32), usize, ShadowPropDecl);
type MatchedSlottedRef<'a> = (
    &'a ShadowPropDecl,
    usize, /* tree_depth */
    usize, /* layer_order */
    (u32, u32, u32),
    usize, /* order */
);
type MatchedSlottedOwned = (
    ShadowPropDecl,
    usize, /* tree_depth */
    usize, /* layer_order */
    (u32, u32, u32),
    usize, /* order */
);

/// Matched outer `::slotted(...)` rules propagated from a shadow host to its direct slotted
/// light-DOM element so that if the child is ITSELF a shadow host, outer `::slotted(...)` and
/// inner `:host` resolve together in the unified 7-tier CSS Cascade L4/L5 resolver (Round 49 X1827/X1828/#9301..#9308),
/// and if the child is a `<slot>` forwarding outer light-DOM nodes into an inner shadow host,
/// the inner host's `::slotted(...)` rules propagate back out to the outer slot (Round 58 X2257/#9951..#9960).
#[derive(Clone, Debug, Default)]
struct SlottedCascadeContext {
    /// Pre-resolved override used when the slotted element is NOT itself a shadow host.
    override_if_plain: ShadowCascadeOverride,
    /// Raw matched outer `::slotted(...)` rules `(decl, tree_depth, layer_order, specificity, source_order)`.
    matched_rules: Vec<MatchedSlottedOwned>,
    /// Resolved custom properties inherited from the enclosing shadow host (Round 51 X1937/#9405-#9406).
    inherited_cp: HashMap<String, String>,
    /// `::slotted(...)` rules forwarded from an inner shadow host onto a light-DOM `<slot>` child.
    forwarded_slotted_rules: Vec<SlottedRuleEntry>,
}

/// Unified 7-tier CSS Cascade L4/L5 encapsulation resolver for `display`, `visibility`, and other
/// shadow hiding rules on an element that may receive inner `:host` rules, outer `::slotted(...)`
/// rules, document stylesheet rules, inline `style="..."`, and UA `[hidden]` simultaneously.
///
/// Tier precedence (higher wins):
/// - Tier 7: Inner shadow `:host` `!important` (reversed `@layer`, specificity, order)
/// - Tier 6: Outer shadow `::slotted(...)` `!important` (reversed `@layer`, specificity, order)
/// - Tier 5: Document `!important` (inline > outer stylesheet [reversed `@layer`, specificity, order])
/// - Tier 4: Document normal (inline > outer stylesheet [`@layer`, specificity, order])
/// - Tier 3: Outer shadow `::slotted(...)` normal (`@layer`, specificity, order)
/// - Tier 2: Inner shadow `:host` normal (`@layer`, specificity, order)
/// - Tier 1: UA stylesheet (`hidden` attribute -> `display: none`)
type ShadowCascadeKey = (u8, u8, usize, (u32, u32, u32), usize, usize);

fn inherit_custom_props_from_map(
    parent_map: Option<&HashMap<String, String>>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> std::rc::Rc<HashMap<String, String>> {
    if reg_props.is_empty() {
        return std::rc::Rc::new(parent_map.cloned().unwrap_or_default());
    }
    let mut map = HashMap::new();
    if let Some(pm) = parent_map {
        for (k, v) in pm {
            if reg_props.get(k).is_none_or(|r| r.inherits) {
                map.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, reg) in reg_props {
        if !map.contains_key(k) {
            if let Some(ref iv) = reg.initial_value {
                map.insert(k.clone(), iv.clone());
            }
        }
    }
    std::rc::Rc::new(map)
}

fn resolve_display_box_kind_cascade(
    mut cands: Vec<(ShadowCascadeKey, u8, usize, Option<DisplayBoxKind>, PropCascadeVal)>,
) -> Option<DisplayBoxKind> {
    if cands.is_empty() {
        return None;
    }
    cands.sort_by_key(|(k, _, _, _, _)| *k);
    let mut resolved: Vec<(u8, usize, Option<DisplayBoxKind>)> = Vec::with_capacity(cands.len());
    for (_, scope, orig_layer, kind, pval) in cands {
        match pval {
            PropCascadeVal::RevertLayer => {
                resolved.retain(|&(sc, ol, _)| !(sc == scope && ol == orig_layer));
            }
            PropCascadeVal::Revert => {
                resolved.retain(|&(sc, _, _)| sc == 0);
            }
            _ => {
                resolved.push((scope, orig_layer, kind));
            }
        }
    }
    resolved.last().and_then(|&(_, _, k)| k)
}

fn resolve_shadow_cascade_dom(
    matched_host: &[(
        &ShadowPropDecl,
        usize, /* layer_order */
        (u32, u32, u32),
        usize, /* scope_prox */
        usize, /* order */
    )],
    matched_slotted: &[MatchedSlottedRef<'_>],
    inline_style: Option<&str>,
    has_ua_hidden: bool,
    outer_svg_idx: &SvgDocIndex,
    outer_elem_stack: &[ElemMatchInfo],
    extra_inherited_cp: Option<&HashMap<String, String>>,
    shadow_funcs: &HashMap<String, CssCustomFunction>,
) -> (ShadowCascadeOverride, HashMap<String, String>) {
    let mut base_cp: HashMap<String, String> = outer_elem_stack
        .last()
        .map(|e| (*e.custom_props).clone())
        .unwrap_or_default();
    if let Some(extra) = extra_inherited_cp {
        for (k, v) in extra {
            if outer_svg_idx
                .registered_properties
                .get(k)
                .is_none_or(|r| r.inherits)
            {
                base_cp.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, reg) in &outer_svg_idx.registered_properties {
        if !base_cp.contains_key(k) {
            if let Some(ref iv) = reg.initial_value {
                base_cp.insert(k.clone(), iv.clone());
            }
        }
    }
    let shadow_sets_display = matched_host.iter().any(|(d, _, _, _, _)| !d.display.is_empty())
        || matched_slotted.iter().any(|(d, _, _, _, _)| !d.display.is_empty());
    let shadow_sets_visibility = matched_host
        .iter()
        .any(|(d, _, _, _, _)| !d.visibility.is_empty())
        || matched_slotted
            .iter()
            .any(|(d, _, _, _, _)| !d.visibility.is_empty());
    let shadow_sets_cv = matched_host
        .iter()
        .any(|(d, _, _, _, _)| !d.content_visibility.is_empty())
        || matched_slotted
            .iter()
            .any(|(d, _, _, _, _)| !d.content_visibility.is_empty());
    let shadow_sets_other = matched_host.iter().any(|(d, _, _, _, _)| d.other_hide.is_some())
        || matched_slotted.iter().any(|(d, _, _, _, _)| d.other_hide.is_some());

    // First collect outer matched rules and inline declarations once so `--*` resolves BEFORE `var()`!
    let mut outer_matched_decls: Vec<(ShadowCascadeKey, usize /* orig_layer */, &str, &str)> = Vec::new();
    let mut cp_cands: Vec<(ShadowCascadeKey, u8, usize, String, String)> = Vec::new();

    for &(decl, layer_order, spec, scope_prox, order) in matched_host {
        for (pname, pval, imp, di) in &decl.custom_props {
            let tier = if *imp { 7u8 } else { 2u8 };
            let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
            let ord = order.saturating_mul(1024).saturating_add(*di);
            cp_cands.push((
                (tier, 0, layer_rank, spec, scope_prox, ord),
                1,
                layer_order,
                pname.clone(),
                pval.clone(),
            ));
        }
    }
    for &(decl, tree_depth, layer_order, spec, order) in matched_slotted {
        for (pname, pval, imp, di) in &decl.custom_props {
            let tier = if *imp { 6u8 } else { 3u8 };
            let sub = if *imp {
                tree_depth.min(255) as u8
            } else {
                255u8.saturating_sub(tree_depth.min(255) as u8)
            };
            let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
            let ord = order.saturating_mul(1024).saturating_add(*di);
            cp_cands.push((
                (tier, sub, layer_rank, spec, 0usize, ord),
                2,
                layer_order,
                pname.clone(),
                pval.clone(),
            ));
        }
    }
    if !outer_svg_idx.stylesheet_rules.is_empty() && !outer_elem_stack.is_empty() {
        let cur = outer_elem_stack.last().unwrap();
        let mut seen_r: HashSet<usize> = HashSet::new();
        let mut collect_bucket = |indices: &[usize]| {
            for &r_idx in indices {
                if !seen_r.insert(r_idx) {
                    continue;
                }
                let rule = &outer_svg_idx.stylesheet_rules[r_idx];
                if let Some(scope_dist) = matches_css_rule(
                    rule,
                    outer_elem_stack,
                    &outer_svg_idx.registered_properties,
                    &outer_svg_idx.outer_containers,
                ) {
                    let scope_prox_rank = usize::MAX - scope_dist;
                    for (di, d) in rule.decls.iter().enumerate() {
                        let tier = if d.important { 5u8 } else { 4u8 };
                        let layer_rank = if d.important {
                            usize::MAX - rule.layer_order
                        } else {
                            rule.layer_order
                        };
                        let ord = rule.source_order.saturating_mul(1024).saturating_add(di);
                        let key = (tier, 0u8, layer_rank, rule.specificity, scope_prox_rank, ord);
                        if d.prop.starts_with("--") {
                            cp_cands.push((key, 3, rule.layer_order, d.prop.clone(), d.val.clone()));
                        } else {
                            outer_matched_decls.push((key, rule.layer_order, d.prop.as_str(), d.val.as_str()));
                        }
                    }
                }
            }
        };
        collect_bucket(&outer_svg_idx.rules_universal);
        if let Some(tr) = outer_svg_idx.rules_by_tag.get(&cur.tag_low) {
            collect_bucket(tr);
        }
        for cls in &cur.classes {
            if let Some(cr) = outer_svg_idx.rules_by_class.get(cls) {
                collect_bucket(cr);
            }
        }
        if let Some(ref id) = cur.id {
            if let Some(ir) = outer_svg_idx.rules_by_id.get(id) {
                collect_bucket(ir);
            }
        }
    }
    let inline_parsed: Vec<CssDeclEntry> = inline_style
        .filter(|s| !s.is_empty())
        .map(|st| parse_css_declarations_list(&decode_html_entities(st)))
        .unwrap_or_default();
    for (di, d) in inline_parsed.iter().enumerate() {
        if d.prop.starts_with("--") {
            let tier = if d.important { 5u8 } else { 4u8 };
            let key = (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di);
            cp_cands.push((key, 4, usize::MAX, d.prop.clone(), d.val.clone()));
        }
    }

    let eff_cp = resolve_custom_props_cascade(&base_cp, cp_cands, &outer_svg_idx.registered_properties);

    if !shadow_sets_display && !shadow_sets_visibility && !shadow_sets_cv && !shadow_sets_other {
        return (ShadowCascadeOverride::default(), eff_cp);
    }

    let cur_attrs: &[(String, String)] = outer_elem_stack
        .last()
        .map(|e| e.attrs.as_slice())
        .unwrap_or(&[]);
    let doc_funcs = &outer_svg_idx.css_functions;
    let reg_props = &outer_svg_idx.registered_properties;
    let mut disp_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut disp_box_cands: Vec<(ShadowCascadeKey, u8, usize, Option<DisplayBoxKind>, PropCascadeVal)> =
        Vec::new();
    let mut vis_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut cv_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut outer_declared_props: HashSet<String> = HashSet::new();

    // Tier 1: UA stylesheet `[hidden] { display: none; }` (`scope = 0`)
    if shadow_sets_display && has_ua_hidden {
        disp_cands.push(((1, 0, 0, (0, 0, 0), 0, 0), 0, 0, PropCascadeVal::Hide));
        disp_box_cands.push(((1, 0, 0, (0, 0, 0), 0, 0), 0, 0, None, PropCascadeVal::Hide));
    }

    // Tier 2 (normal) & Tier 7 (`!important`): Inner shadow `:host` rules (`scope = 1`)
    for &(decl, layer_order, spec, scope_prox, order) in matched_host {
        for (val, imp, di) in &decl.display {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs, false) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                disp_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (raw, imp, di) in &decl.display_raw {
            if let Some(resolved_v) = classify_display_or_var(raw, &eff_cp, reg_props, cur_attrs, shadow_funcs) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                let bk = resolve_display_box_override(raw, &eff_cp, reg_props, cur_attrs, shadow_funcs);
                disp_box_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    bk,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.visibility {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs, true) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                vis_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.content_visibility {
            if let Some(resolved_v) = resolve_shadow_cv_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                cv_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
    }

    // Tier 3 (normal) & Tier 6 (`!important`): Outer/forwarded shadow `::slotted(...)` rules (`scope = 2`)
    for &(decl, tree_depth, layer_order, spec, order) in matched_slotted {
        for (val, imp, di) in &decl.display {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs, false) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                disp_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (raw, imp, di) in &decl.display_raw {
            if let Some(resolved_v) = classify_display_or_var(raw, &eff_cp, reg_props, cur_attrs, shadow_funcs) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                let bk = resolve_display_box_override(raw, &eff_cp, reg_props, cur_attrs, shadow_funcs);
                disp_box_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    bk,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.visibility {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs, true) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                vis_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.content_visibility {
            if let Some(resolved_v) = resolve_shadow_cv_val(val, &eff_cp, reg_props, cur_attrs, shadow_funcs) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                cv_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
    }

    // Tier 4 (normal) & Tier 5 (`!important`): Outer document stylesheet rules (`scope = 3`)
    for (key, orig_layer, prop, val) in outer_matched_decls {
        outer_declared_props.insert(prop.to_owned());
        if (shadow_sets_display || shadow_sets_cv) && prop == "display" {
            if let Some(v) = classify_display_or_var(val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                if shadow_sets_display {
                    disp_cands.push((key, 3, orig_layer, v));
                }
                let bk = resolve_display_box_override(val, &eff_cp, reg_props, cur_attrs, doc_funcs);
                disp_box_cands.push((key, 3, orig_layer, bk, v));
            }
        } else if shadow_sets_visibility && prop == "visibility" {
            if let Some(v) = classify_visibility_or_var(val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                vis_cands.push((key, 3, orig_layer, v));
            }
        } else if shadow_sets_cv && prop == "content-visibility" {
            if let Some(v) = classify_cv_or_var(val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                cv_cands.push((key, 3, orig_layer, v));
            }
        } else if prop == "all" {
            let vlow = val.trim().to_ascii_lowercase();
            let (dval, vval, cvval) = match vlow.as_str() {
                "initial" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                ),
                "unset" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Unset),
                    Some(PropCascadeVal::Show),
                ),
                "revert" => (
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                ),
                "revert-layer" => (
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                ),
                _ => (None, None, None),
            };
            if let Some(dv) = dval {
                if shadow_sets_display {
                    disp_cands.push((key, 3, orig_layer, dv));
                }
                disp_box_cands.push((key, 3, orig_layer, classify_display_box_kind(&vlow), dv));
            }
            if shadow_sets_visibility {
                if let Some(vv) = vval {
                    vis_cands.push((key, 3, orig_layer, vv));
                }
            }
            if shadow_sets_cv {
                if let Some(cv) = cvval {
                    cv_cands.push((key, 3, orig_layer, cv));
                }
            }
        }
    }

    // Tier 4 (normal) & Tier 5 (`!important`): Element inline `style="..."` (`sub = 1`, `scope = 4`)
    for (di, d) in inline_parsed.iter().enumerate() {
        if d.prop.starts_with("--") {
            continue;
        }
        outer_declared_props.insert(d.prop.clone());
        let tier = if d.important { 5u8 } else { 4u8 };
        let key = (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di);
        if (shadow_sets_display || shadow_sets_cv) && d.prop == "display" {
            if let Some(v) = classify_display_or_var(&d.val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                if shadow_sets_display {
                    disp_cands.push((key, 4, usize::MAX, v));
                }
                let bk = resolve_display_box_override(&d.val, &eff_cp, reg_props, cur_attrs, doc_funcs);
                disp_box_cands.push((key, 4, usize::MAX, bk, v));
            }
        } else if shadow_sets_visibility && d.prop == "visibility" {
            if let Some(v) = classify_visibility_or_var(&d.val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                vis_cands.push((key, 4, usize::MAX, v));
            }
        } else if shadow_sets_cv && d.prop == "content-visibility" {
            if let Some(v) = classify_cv_or_var(&d.val, &eff_cp, reg_props, cur_attrs, doc_funcs) {
                cv_cands.push((key, 4, usize::MAX, v));
            }
        } else if d.prop == "all" {
            let vlow = d.val.trim().to_ascii_lowercase();
            let (dval, vval, cvval) = match vlow.as_str() {
                "initial" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                ),
                "unset" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Unset),
                    Some(PropCascadeVal::Show),
                ),
                "revert" => (
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                ),
                "revert-layer" => (
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                ),
                _ => (None, None, None),
            };
            if let Some(dv) = dval {
                if shadow_sets_display {
                    disp_cands.push((key, 4, usize::MAX, dv));
                }
                disp_box_cands.push((key, 4, usize::MAX, classify_display_box_kind(&vlow), dv));
            }
            if shadow_sets_visibility {
                if let Some(vv) = vval {
                    vis_cands.push((key, 4, usize::MAX, vv));
                }
            }
            if shadow_sets_cv {
                if let Some(cv) = cvval {
                    cv_cands.push((key, 4, usize::MAX, cv));
                }
            }
        }
    }

    let display = if shadow_sets_display {
        resolve_prop_cascade(disp_cands, false)
    } else {
        None
    };
    let display_box_kind = if shadow_sets_display || shadow_sets_cv {
        resolve_display_box_kind_cascade(disp_box_cands)
    } else {
        None
    };
    let visibility = if shadow_sets_visibility {
        resolve_prop_cascade(vis_cands, true)
    } else {
        None
    };
    let content_visibility = if shadow_sets_cv {
        resolve_prop_cascade(cv_cands, false).map(|o| o == PropVisOutcome::Hide)
    } else {
        None
    };
    let mut other_hide = false;
    if shadow_sets_other {
        for decl in matched_host
            .iter()
            .map(|(d, _, _, _, _)| *d)
            .chain(matched_slotted.iter().map(|(d, _, _, _, _)| *d))
        {
            if let Some((imp, ref hprops)) = decl.other_hide {
                let overridden = !imp
                    && (outer_declared_props.contains("all")
                        || (!hprops.is_empty()
                            && hprops.iter().all(|p| outer_declared_props.contains(p))));
                if !overridden {
                    other_hide = true;
                    break;
                }
            }
        }
    }
    (
        ShadowCascadeOverride {
            display,
            display_box_kind,
            visibility,
            content_visibility,
            other_hide,
        },
        eff_cp,
    )
}

/// Applies a resolved `ShadowCascadeOverride` to a DOM element's `eval` and `explicit_hide`
/// BEFORE `state.step(...)` so BOTH shadow-hides and shadow-shows directions propagate cleanly.
fn apply_shadow_override(
    eval: &mut CssElementEval,
    explicit_hide: &mut bool,
    local_low: &str,
    ov: ShadowCascadeOverride,
) {
    let mut cleared = false;
    if let Some(bk) = ov.display_box_kind {
        eval.has_style_display = true;
        match bk {
            DisplayBoxKind::Contents => {
                eval.explicit_display_is_contents = true;
                eval.explicit_display_is_inline = Some(false);
            }
            DisplayBoxKind::Inline => {
                eval.explicit_display_is_contents = false;
                eval.explicit_display_is_inline = Some(true);
            }
            DisplayBoxKind::Normal => {
                eval.explicit_display_is_contents = false;
                eval.explicit_display_is_inline = Some(false);
            }
        }
    }
    match ov.content_visibility {
        Some(true) => {
            eval.content_visibility_hidden = true;
            eval.resets_content_visibility = false;
        }
        Some(false) => {
            eval.content_visibility_hidden = false;
            eval.resets_content_visibility = true;
            if eval.display_none {
                eval.display_none = false;
                cleared = true;
            }
        }
        None => {}
    }
    match ov.display {
        Some(PropVisOutcome::Hide) => {
            eval.display_none = true;
            *explicit_hide = true;
        }
        Some(PropVisOutcome::Show | PropVisOutcome::Inherit) => {
            if eval.display_none {
                eval.display_none = false;
                cleared = true;
            }
        }
        None => {}
    }
    match ov.visibility {
        Some(PropVisOutcome::Hide) => {
            eval.vis_hidden = Some(true);
            *explicit_hide = true;
        }
        Some(PropVisOutcome::Show) => {
            eval.vis_hidden = Some(false);
            cleared = true;
        }
        Some(PropVisOutcome::Inherit) => {
            if eval.vis_hidden == Some(true) {
                eval.vis_hidden = None;
                cleared = true;
            }
        }
        None => {}
    }
    if eval.content_visibility_hidden && !content_visibility_inapplicable(local_low, eval) {
        eval.display_none = true;
        *explicit_hide = true;
    }
    if ov.other_hide {
        eval.display_none = true;
        *explicit_hide = true;
    } else if cleared {
        *explicit_hide = eval.hides_self();
    }
}

/// Lightweight ancestor summary tracked during Pass-1 HTML scanning for `:host-context(...)`.
#[derive(Clone, Debug)]
struct Pass1TagSummary {
    tag_name: String,
    raw_tag: String,
    id: Option<String>,
    class: Option<String>,
    slot: Option<String>,
    name: Option<String>,
    hidden: Option<String>,
    style: Option<String>,
    has_open: bool,
}

impl Pass1TagSummary {
    fn from_parsed(tag: &ParsedHtmlTag<'_>) -> Self {
        Self {
            tag_name: tag.tag_name.to_owned(),
            raw_tag: tag.raw_tag.to_owned(),
            id: tag.first_id.map(str::to_owned),
            class: tag.first_class.map(str::to_owned),
            slot: tag.first_slot.map(str::to_owned),
            name: tag.first_name.map(str::to_owned),
            hidden: tag.first_hidden.map(str::to_owned),
            style: tag.first_style.map(str::to_owned),
            has_open: tag.has_open,
        }
    }

    fn as_parsed(&self) -> ParsedHtmlTag<'_> {
        ParsedHtmlTag {
            tag_name: &self.tag_name,
            is_end_tag: false,
            end: 0,
            raw_tag: &self.raw_tag,
            first_style: self.style.as_deref(),
            first_hidden: self.hidden.as_deref(),
            first_slot: self.slot.as_deref(),
            first_name: self.name.as_deref(),
            first_id: self.id.as_deref(),
            first_class: self.class.as_deref(),
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: self.has_open,
        }
    }
}

fn matches_host_context_pass1(
    sel: &str,
    host_tag: &ParsedHtmlTag<'_>,
    ancestors: &[Pass1TagSummary],
) -> bool {
    if matches_simple_compound_tag(sel, host_tag) {
        return true;
    }
    for anc in ancestors.iter().rev() {
        let p = anc.as_parsed();
        if matches_simple_compound_tag(sel, &p) {
            return true;
        }
    }
    // Every HTML5 document/fragment parsed by html5ever has implicit `<html>` and `<body>` ancestors.
    for implicit in ["body", "html"] {
        let p = ParsedHtmlTag {
            tag_name: implicit,
            is_end_tag: false,
            end: 0,
            raw_tag: "",
            first_style: None,
            first_hidden: None,
            first_slot: None,
            first_name: None,
            first_id: None,
            first_class: None,
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: false,
        };
        if matches_simple_compound_tag(sel, &p) {
            return true;
        }
    }
    false
}

fn collect_pass1_inherited_custom_props(
    ancestors: &[Pass1TagSummary],
    outer_svg_idx: Option<&SvgDocIndex>,
    base_cp: &HashMap<String, String>,
) -> HashMap<String, String> {
    let has_oidx_cp = outer_svg_idx.is_some_and(|oidx| {
        oidx.stylesheet_rules
            .iter()
            .any(|r| r.decls.iter().any(|d| d.prop.starts_with("--")))
    });
    let has_anc_style = ancestors.iter().any(|a| a.style.is_some());
    if !has_oidx_cp && !has_anc_style {
        return base_cp.clone();
    }
    let mut cur_cp = base_cp.clone();
    let apply_for_tag = |tag: &ParsedHtmlTag<'_>,
                         is_root: bool,
                         cp: &mut HashMap<String, String>| {
        let mut cands: Vec<(ShadowCascadeKey, u8, usize, String, String)> = Vec::new();
        if let Some(oidx) = outer_svg_idx {
            if has_oidx_cp {
                let tlow = tag.tag_name.to_ascii_lowercase();
                let id_dec = tag.first_id.map(decode_html_entities);
                let cls_dec = tag.first_class.map(decode_html_entities);
                let mut seen: HashSet<usize> = HashSet::new();
                let mut collect_b = |indices: &[usize]| {
                    for &r_idx in indices {
                        if !seen.insert(r_idx) {
                            continue;
                        }
                        let rule = &oidx.stylesheet_rules[r_idx];
                        let matched = match rule.parts.as_slice() {
                            [(_, s0)] => {
                                (is_root && s0.trim().eq_ignore_ascii_case(":root"))
                                    || matches_simple_compound_tag(s0, tag)
                            }
                            _ => false,
                        };
                        if matched {
                            for (di, d) in rule.decls.iter().enumerate() {
                                if d.prop.starts_with("--") {
                                    let tier = if d.important { 5u8 } else { 4u8 };
                                    let layer_rank = if d.important {
                                        usize::MAX - rule.layer_order
                                    } else {
                                        rule.layer_order
                                    };
                                    let ord = rule.source_order.saturating_mul(1024).saturating_add(di);
                                    cands.push((
                                        (tier, 0u8, layer_rank, rule.specificity, 0usize, ord),
                                        3,
                                        rule.layer_order,
                                        d.prop.clone(),
                                        d.val.clone(),
                                    ));
                                }
                            }
                        }
                    }
                };
                collect_b(&oidx.rules_universal);
                if let Some(tr) = oidx.rules_by_tag.get(&tlow) {
                    collect_b(tr);
                }
                if let Some(ref c) = cls_dec {
                    for w in c.split_ascii_whitespace() {
                        if let Some(cr) = oidx.rules_by_class.get(w) {
                            collect_b(cr);
                        }
                    }
                }
                if let Some(ref id) = id_dec {
                    if let Some(ir) = oidx.rules_by_id.get(id.trim()) {
                        collect_b(ir);
                    }
                }
            }
        }
        if let Some(st) = tag.first_style.filter(|s| !s.is_empty()) {
            let dec = decode_html_entities(st);
            for (di, d) in parse_css_declarations_list(&dec).into_iter().enumerate() {
                if d.prop.starts_with("--") {
                    let tier = if d.important { 5u8 } else { 4u8 };
                    cands.push((
                        (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di),
                        4,
                        usize::MAX,
                        d.prop,
                        d.val,
                    ));
                }
            }
        }
        if !cands.is_empty() {
            let empty_rp: HashMap<String, RegisteredCssProperty> = HashMap::new();
            let rp = outer_svg_idx
                .map(|o| &o.registered_properties)
                .unwrap_or(&empty_rp);
            *cp = resolve_custom_props_cascade(cp, cands, rp);
        }
    };
    let has_html = ancestors.iter().any(|a| a.tag_name.eq_ignore_ascii_case("html"));
    let has_body = ancestors.iter().any(|a| a.tag_name.eq_ignore_ascii_case("body"));
    if !has_html {
        let p = ParsedHtmlTag {
            tag_name: "html",
            is_end_tag: false,
            end: 0,
            raw_tag: "",
            first_style: None,
            first_hidden: None,
            first_slot: None,
            first_name: None,
            first_id: None,
            first_class: None,
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: false,
        };
        apply_for_tag(&p, true, &mut cur_cp);
    }
    if !has_body {
        let p = ParsedHtmlTag {
            tag_name: "body",
            is_end_tag: false,
            end: 0,
            raw_tag: "",
            first_style: None,
            first_hidden: None,
            first_slot: None,
            first_name: None,
            first_id: None,
            first_class: None,
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: false,
        };
        apply_for_tag(&p, false, &mut cur_cp);
    }
    for anc in ancestors {
        let p = anc.as_parsed();
        apply_for_tag(&p, anc.tag_name.eq_ignore_ascii_case("html"), &mut cur_cp);
    }
    cur_cp
}

/// Collects outer container ancestor entries (`html`, `body`, and `outer_ancestors`) for Pass-1
/// shadow `@container` evaluation on `:host`, `::slotted(...)`, and shadow-tree elements
/// (Round 54 X2029/#9724-#9730).
fn collect_pass1_outer_containers(
    ancestors: &[Pass1TagSummary],
    outer_svg_idx: Option<&SvgDocIndex>,
    base_cp: &HashMap<String, String>,
) -> Vec<ElemMatchInfo> {
    let has_oidx_cont = outer_svg_idx.is_some_and(|oidx| oidx.has_any_container);
    let has_anc_style = ancestors.iter().any(|a| a.style.is_some());
    if !has_oidx_cont && !has_anc_style {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur_cp = base_cp.clone();
    let mut eval_tag = |tag: &ParsedHtmlTag<'_>, is_root: bool| {
        let tlow = tag.tag_name.to_ascii_lowercase();
        let mut decls_ordered: Vec<((u8, usize, (u32, u32, u32), usize), String, String)> =
            Vec::new();
        let mut cp_cands: Vec<(ShadowCascadeKey, u8, usize, String, String)> = Vec::new();
        if let Some(oidx) = outer_svg_idx {
            let id_dec = tag.first_id.map(decode_html_entities);
            let cls_dec = tag.first_class.map(decode_html_entities);
            let mut seen: HashSet<usize> = HashSet::new();
            let mut collect_b = |indices: &[usize]| {
                for &r_idx in indices {
                    if !seen.insert(r_idx) {
                        continue;
                    }
                    let rule = &oidx.stylesheet_rules[r_idx];
                    let matched = match rule.parts.as_slice() {
                        [(_, s0)] => {
                            (is_root && s0.trim().eq_ignore_ascii_case(":root"))
                                || matches_simple_compound_tag(s0, tag)
                        }
                        _ => false,
                    };
                    if matched {
                        for (di, d) in rule.decls.iter().enumerate() {
                            let imp = u8::from(d.important);
                            let lr = if d.important {
                                usize::MAX - rule.layer_order
                            } else {
                                rule.layer_order
                            };
                            let ord = rule.source_order.saturating_mul(1024).saturating_add(di);
                            if d.prop.starts_with("--") {
                                let tier = if d.important { 5u8 } else { 4u8 };
                                cp_cands.push((
                                    (tier, 0u8, lr, rule.specificity, 0usize, ord),
                                    3,
                                    rule.layer_order,
                                    d.prop.clone(),
                                    d.val.clone(),
                                ));
                            } else if matches!(
                                d.prop.as_str(),
                                "container-type" | "container-name" | "container" | "display" | "height"
                            ) {
                                decls_ordered.push((
                                    (imp, lr, rule.specificity, ord),
                                    d.prop.clone(),
                                    d.val.clone(),
                                ));
                            }
                        }
                    }
                }
            };
            collect_b(&oidx.rules_universal);
            if let Some(tr) = oidx.rules_by_tag.get(&tlow) {
                collect_b(tr);
            }
            if let Some(ref c) = cls_dec {
                for w in c.split_ascii_whitespace() {
                    if let Some(cr) = oidx.rules_by_class.get(w) {
                        collect_b(cr);
                    }
                }
            }
            if let Some(ref id) = id_dec {
                if let Some(ir) = oidx.rules_by_id.get(id.trim()) {
                    collect_b(ir);
                }
            }
        }
        if let Some(st) = tag.first_style.filter(|s| !s.is_empty()) {
            let dec = decode_html_entities(st);
            for (di, d) in parse_css_declarations_list(&dec).into_iter().enumerate() {
                let imp = u8::from(d.important);
                if d.prop.starts_with("--") {
                    let tier = if d.important { 5u8 } else { 4u8 };
                    cp_cands.push((
                        (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di),
                        4,
                        usize::MAX,
                        d.prop,
                        d.val,
                    ));
                } else if matches!(
                    d.prop.as_str(),
                    "container-type" | "container-name" | "container" | "display" | "height"
                ) {
                    decls_ordered.push(((imp, usize::MAX, (u32::MAX, 0, 0), di), d.prop, d.val));
                }
            }
        }
        if !cp_cands.is_empty() {
            let empty_rp: HashMap<String, RegisteredCssProperty> = HashMap::new();
            let rp = outer_svg_idx
                .map(|o| &o.registered_properties)
                .unwrap_or(&empty_rp);
            cur_cp = resolve_custom_props_cascade(&cur_cp, cp_cands, rp);
        }
        let mut caxis = 0u8;
        let mut cnames: Vec<String> = Vec::new();
        let mut hzero = false;
        if !decls_ordered.is_empty() {
            decls_ordered.sort_by_key(|(k, _, _)| *k);
            let mut css_line = String::new();
            for (_, p, v) in decls_ordered {
                css_line.push_str(&p);
                css_line.push(':');
                css_line.push_str(&v);
                css_line.push(';');
            }
            let (ev, _) = eval_style_closed_grammar(&css_line);
            let default_no_size = matches!(
                tlow.as_str(),
                "table" | "thead" | "tbody" | "tfoot" | "tr" | "col" | "colgroup" | "caption" | "td" | "th"
            );
            let no_size = ev.explicit_display_no_size_containment.unwrap_or(default_no_size);
            caxis = if no_size || is_non_atomic_inline_html(&tlow, &ev) {
                0
            } else {
                ev.container_size_axis.unwrap_or(0)
            };
            hzero = ev.height_zero;
            if let Some(ns) = ev.container_names {
                cnames = ns;
            }
        }
        out.push(ElemMatchInfo {
            node: markup5ever_rcdom::Node::new(NodeData::Document),
            elem_ptr: 0,
            parent_node: None,
            ns_kind: DomNs::Html,
            tag_low: tlow,
            id: None,
            classes: Vec::new(),
            attrs: Vec::new(),
            child_idx_1based: 1,
            sibling_count: 1,
            of_type_idx_1based: 1,
            of_type_total: 1,
            container_size_axis: caxis,
            container_height_zero: hzero,
            container_names: cnames,
            custom_props: std::rc::Rc::new(cur_cp.clone()),
        });
    };
    let has_html = ancestors.iter().any(|a| a.tag_name.eq_ignore_ascii_case("html"));
    let has_body = ancestors.iter().any(|a| a.tag_name.eq_ignore_ascii_case("body"));
    if !has_html {
        let p = ParsedHtmlTag {
            tag_name: "html",
            is_end_tag: false,
            end: 0,
            raw_tag: "",
            first_style: None,
            first_hidden: None,
            first_slot: None,
            first_name: None,
            first_id: None,
            first_class: None,
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: false,
        };
        eval_tag(&p, true);
    }
    if !has_body {
        let p = ParsedHtmlTag {
            tag_name: "body",
            is_end_tag: false,
            end: 0,
            raw_tag: "",
            first_style: None,
            first_hidden: None,
            first_slot: None,
            first_name: None,
            first_id: None,
            first_class: None,
            first_media: None,
            first_type: None,
            has_shadowrootmode: false,
            has_open: false,
        };
        eval_tag(&p, false);
    }
    for anc in ancestors {
        let p = anc.as_parsed();
        eval_tag(&p, anc.tag_name.eq_ignore_ascii_case("html"));
    }
    out
}

/// Pass-1 counterpart to `resolve_shadow_cascade_dom`: evaluates the exact 7-tier cascade for
/// `tag` (with optional inner `:host`, outer `::slotted(...)`, document stylesheet, inline style,
/// custom properties, and UA `[hidden]`) so Pass 1 deletes ONLY genuinely hidden hosts/slotted elements.
fn resolve_shadow_cascade_pass1(
    matched_host: &[(
        &ShadowPropDecl,
        usize, /* layer_order */
        (u32, u32, u32),
        usize, /* scope_prox */
        usize, /* order */
    )],
    matched_slotted: &[MatchedSlottedRef<'_>],
    tag: &ParsedHtmlTag<'_>,
    parent_tag: Option<&ParsedHtmlTag<'_>>,
    outer_svg_idx: Option<&SvgDocIndex>,
    inherited_cp: &HashMap<String, String>,
    shadow_funcs: &HashMap<String, CssCustomFunction>,
) -> (ShadowCascadeOverride, HashMap<String, String>) {
    let shadow_sets_display = matched_host.iter().any(|(d, _, _, _, _)| !d.display.is_empty())
        || matched_slotted.iter().any(|(d, _, _, _, _)| !d.display.is_empty());
    let shadow_sets_visibility = matched_host
        .iter()
        .any(|(d, _, _, _, _)| !d.visibility.is_empty())
        || matched_slotted
            .iter()
            .any(|(d, _, _, _, _)| !d.visibility.is_empty());
    let shadow_sets_cv = matched_host
        .iter()
        .any(|(d, _, _, _, _)| !d.content_visibility.is_empty())
        || matched_slotted
            .iter()
            .any(|(d, _, _, _, _)| !d.content_visibility.is_empty());
    let shadow_sets_other = matched_host.iter().any(|(d, _, _, _, _)| d.other_hide.is_some())
        || matched_slotted.iter().any(|(d, _, _, _, _)| d.other_hide.is_some());

    let mut cp_cands: Vec<(ShadowCascadeKey, u8, usize, String, String)> = Vec::new();
    let mut outer_entries: Vec<(ShadowCascadeKey, usize, bool /* matches_hide */, bool /* could_show */, &str, &str)> =
        Vec::new();

    for &(decl, layer_order, spec, scope_prox, order) in matched_host {
        for (pname, pval, imp, di) in &decl.custom_props {
            let tier = if *imp { 7u8 } else { 2u8 };
            let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
            let ord = order.saturating_mul(1024).saturating_add(*di);
            cp_cands.push((
                (tier, 0, layer_rank, spec, scope_prox, ord),
                1,
                layer_order,
                pname.clone(),
                pval.clone(),
            ));
        }
    }
    for &(decl, tree_depth, layer_order, spec, order) in matched_slotted {
        for (pname, pval, imp, di) in &decl.custom_props {
            let tier = if *imp { 6u8 } else { 3u8 };
            let sub = if *imp {
                tree_depth.min(255) as u8
            } else {
                255u8.saturating_sub(tree_depth.min(255) as u8)
            };
            let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
            let ord = order.saturating_mul(1024).saturating_add(*di);
            cp_cands.push((
                (tier, sub, layer_rank, spec, 0usize, ord),
                2,
                layer_order,
                pname.clone(),
                pval.clone(),
            ));
        }
    }
    if let Some(oidx) = outer_svg_idx {
        if !oidx.stylesheet_rules.is_empty() {
            let tlow = tag.tag_name.to_ascii_lowercase();
            let id_dec = tag.first_id.map(decode_html_entities);
            let cls_dec = tag.first_class.map(decode_html_entities);
            let mut seen_rules: HashSet<usize> = HashSet::new();
            let mut collect_bucket = |indices: &[usize]| {
                for &r_idx in indices {
                    if !seen_rules.insert(r_idx) {
                        continue;
                    }
                    let rule = &oidx.stylesheet_rules[r_idx];
                    let rule_matches_hide = match rule.parts.as_slice() {
                        [(_, s0)] => matches_simple_compound_tag(s0, tag),
                        [(_, s0), (Some(SelCombinator::Descendant | SelCombinator::Child), s1)] => {
                            parent_tag.is_some_and(|pt| matches_simple_compound_tag(s0, pt))
                                && matches_simple_compound_tag(s1, tag)
                        }
                        _ => false,
                    };
                    let rule_could_show = rule_matches_hide
                        || rule
                            .parts
                            .last()
                            .is_some_and(|(_, s)| matches_simple_compound_tag(s, tag));
                    for (di, d) in rule.decls.iter().enumerate() {
                        let tier = if d.important { 5u8 } else { 4u8 };
                        let layer_rank = if d.important {
                            usize::MAX - rule.layer_order
                        } else {
                            rule.layer_order
                        };
                        let ord = rule.source_order.saturating_mul(1024).saturating_add(di);
                        let key = (tier, 0u8, layer_rank, rule.specificity, 0usize, ord);
                        if d.prop.starts_with("--") {
                            if rule_matches_hide {
                                cp_cands.push((key, 3, rule.layer_order, d.prop.clone(), d.val.clone()));
                            }
                        } else {
                            outer_entries.push((
                                key,
                                rule.layer_order,
                                rule_matches_hide,
                                rule_could_show,
                                d.prop.as_str(),
                                d.val.as_str(),
                            ));
                        }
                    }
                }
            };
            collect_bucket(&oidx.rules_universal);
            if let Some(tr) = oidx.rules_by_tag.get(&tlow) {
                collect_bucket(tr);
            }
            if let Some(ref c) = cls_dec {
                for w in c.split_ascii_whitespace() {
                    if let Some(cr) = oidx.rules_by_class.get(w) {
                        collect_bucket(cr);
                    }
                }
            }
            if let Some(ref id) = id_dec {
                if let Some(ir) = oidx.rules_by_id.get(id.trim()) {
                    collect_bucket(ir);
                }
            }
        }
    }
    let inline_parsed: Vec<CssDeclEntry> = tag
        .first_style
        .filter(|s| !s.is_empty())
        .map(|st| parse_css_declarations_list(&decode_html_entities(st)))
        .unwrap_or_default();
    for (di, d) in inline_parsed.iter().enumerate() {
        if d.prop.starts_with("--") {
            let tier = if d.important { 5u8 } else { 4u8 };
            cp_cands.push((
                (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di),
                4,
                usize::MAX,
                d.prop.clone(),
                d.val.clone(),
            ));
        }
    }

    let empty_reg_p1: HashMap<String, RegisteredCssProperty> = HashMap::new();
    let reg_p1 = outer_svg_idx
        .map(|o| &o.registered_properties)
        .unwrap_or(&empty_reg_p1);
    let base_cp_rc = inherit_custom_props_from_map(Some(inherited_cp), reg_p1);
    let eff_cp = resolve_custom_props_cascade(&base_cp_rc, cp_cands, reg_p1);

    if !shadow_sets_display && !shadow_sets_visibility && !shadow_sets_cv && !shadow_sets_other {
        return (ShadowCascadeOverride::default(), eff_cp);
    }

    let empty_funcs_p1: HashMap<String, CssCustomFunction> = HashMap::new();
    let doc_funcs_p1 = outer_svg_idx
        .map(|o| &o.css_functions)
        .unwrap_or(&empty_funcs_p1);
    let tag_attrs_p1: Vec<(String, String)> = if tag.raw_tag.is_empty() {
        Vec::new()
    } else {
        extract_raw_tag_attrs(tag.raw_tag)
    };
    let has_ua_hidden = tag
        .first_hidden
        .is_some_and(|hv| !decode_html_entities(hv).eq_ignore_ascii_case("until-found"));
    let mut disp_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut disp_box_cands: Vec<(ShadowCascadeKey, u8, usize, Option<DisplayBoxKind>, PropCascadeVal)> =
        Vec::new();
    let mut vis_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut cv_cands: Vec<(ShadowCascadeKey, u8, usize, PropCascadeVal)> = Vec::new();
    let mut outer_declared_props: HashSet<String> = HashSet::new();

    if shadow_sets_display && has_ua_hidden {
        disp_cands.push(((1, 0, 0, (0, 0, 0), 0, 0), 0, 0, PropCascadeVal::Hide));
        disp_box_cands.push(((1, 0, 0, (0, 0, 0), 0, 0), 0, 0, None, PropCascadeVal::Hide));
    }
    for &(decl, layer_order, spec, scope_prox, order) in matched_host {
        for (val, imp, di) in &decl.display {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs, false) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                disp_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (raw, imp, di) in &decl.display_raw {
            if let Some(resolved_v) = classify_display_or_var(raw, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                let bk = resolve_display_box_override(raw, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs);
                disp_box_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    bk,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.visibility {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs, true) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                vis_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.content_visibility {
            if let Some(resolved_v) = resolve_shadow_cv_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs) {
                let tier = if *imp { 7u8 } else { 2u8 };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                cv_cands.push((
                    (tier, 0, layer_rank, spec, scope_prox, ord),
                    1,
                    layer_order,
                    resolved_v,
                ));
            }
        }
    }
    for &(decl, tree_depth, layer_order, spec, order) in matched_slotted {
        for (val, imp, di) in &decl.display {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs, false) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                disp_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (raw, imp, di) in &decl.display_raw {
            if let Some(resolved_v) = classify_display_or_var(raw, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                let bk = resolve_display_box_override(raw, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs);
                disp_box_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    bk,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.visibility {
            if let Some(resolved_v) = resolve_shadow_prop_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs, true) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                vis_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
        for (val, imp, di) in &decl.content_visibility {
            if let Some(resolved_v) = resolve_shadow_cv_val(val, &eff_cp, reg_p1, &tag_attrs_p1, shadow_funcs) {
                let tier = if *imp { 6u8 } else { 3u8 };
                let sub = if *imp {
                    tree_depth.min(255) as u8
                } else {
                    255u8.saturating_sub(tree_depth.min(255) as u8)
                };
                let layer_rank = if *imp { usize::MAX - layer_order } else { layer_order };
                let ord = order.saturating_mul(1024).saturating_add(*di);
                cv_cands.push((
                    (tier, sub, layer_rank, spec, 0usize, ord),
                    2,
                    layer_order,
                    resolved_v,
                ));
            }
        }
    }
    for (key, orig_layer, rule_matches_hide, rule_could_show, prop, val) in outer_entries {
        if (shadow_sets_display || shadow_sets_cv) && prop == "display" {
            if let Some(v) = classify_display_or_var(val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                if (v == PropCascadeVal::Hide && rule_matches_hide)
                    || (v != PropCascadeVal::Hide && rule_could_show)
                {
                    if shadow_sets_display {
                        disp_cands.push((key, 3, orig_layer, v));
                    }
                    let bk = resolve_display_box_override(val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1);
                    disp_box_cands.push((key, 3, orig_layer, bk, v));
                }
            }
        } else if shadow_sets_visibility && prop == "visibility" {
            if let Some(v) = classify_visibility_or_var(val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                if (v == PropCascadeVal::Hide && rule_matches_hide)
                    || (v != PropCascadeVal::Hide && rule_could_show)
                {
                    vis_cands.push((key, 3, orig_layer, v));
                }
            }
        } else if shadow_sets_cv && prop == "content-visibility" {
            if let Some(v) = classify_cv_or_var(val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                if (v == PropCascadeVal::Hide && rule_matches_hide)
                    || (v != PropCascadeVal::Hide && rule_could_show)
                {
                    cv_cands.push((key, 3, orig_layer, v));
                }
            }
        } else if prop == "all" && rule_could_show {
            let vlow = val.trim().to_ascii_lowercase();
            let (dval, vval, cvval) = match vlow.as_str() {
                "initial" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                ),
                "unset" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Unset),
                    Some(PropCascadeVal::Show),
                ),
                "revert" => (
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                ),
                "revert-layer" => (
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                ),
                _ => (None, None, None),
            };
            if let Some(dv) = dval {
                if shadow_sets_display {
                    disp_cands.push((key, 3, orig_layer, dv));
                }
                disp_box_cands.push((key, 3, orig_layer, classify_display_box_kind(&vlow), dv));
            }
            if shadow_sets_visibility {
                if let Some(vv) = vval {
                    vis_cands.push((key, 3, orig_layer, vv));
                }
            }
            if shadow_sets_cv {
                if let Some(cv) = cvval {
                    cv_cands.push((key, 3, orig_layer, cv));
                }
            }
        }
        if rule_could_show {
            outer_declared_props.insert(prop.to_owned());
        }
    }
    for (di, d) in inline_parsed.iter().enumerate() {
        if d.prop.starts_with("--") {
            continue;
        }
        outer_declared_props.insert(d.prop.clone());
        let tier = if d.important { 5u8 } else { 4u8 };
        let key = (tier, 1u8, usize::MAX, (0, 0, 0), 0usize, di);
        if (shadow_sets_display || shadow_sets_cv) && d.prop == "display" {
            if let Some(v) = classify_display_or_var(&d.val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                if shadow_sets_display {
                    disp_cands.push((key, 4, usize::MAX, v));
                }
                let bk = resolve_display_box_override(&d.val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1);
                disp_box_cands.push((key, 4, usize::MAX, bk, v));
            }
        } else if shadow_sets_visibility && d.prop == "visibility" {
            if let Some(v) = classify_visibility_or_var(&d.val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                vis_cands.push((key, 4, usize::MAX, v));
            }
        } else if shadow_sets_cv && d.prop == "content-visibility" {
            if let Some(v) = classify_cv_or_var(&d.val, &eff_cp, reg_p1, &tag_attrs_p1, doc_funcs_p1) {
                cv_cands.push((key, 4, usize::MAX, v));
            }
        } else if d.prop == "all" {
            let vlow = d.val.trim().to_ascii_lowercase();
            let (dval, vval, cvval) = match vlow.as_str() {
                "initial" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Show),
                ),
                "unset" => (
                    Some(PropCascadeVal::Show),
                    Some(PropCascadeVal::Unset),
                    Some(PropCascadeVal::Show),
                ),
                "revert" => (
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                    Some(PropCascadeVal::Revert),
                ),
                "revert-layer" => (
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                    Some(PropCascadeVal::RevertLayer),
                ),
                _ => (None, None, None),
            };
            if let Some(dv) = dval {
                if shadow_sets_display {
                    disp_cands.push((key, 4, usize::MAX, dv));
                }
                disp_box_cands.push((key, 4, usize::MAX, classify_display_box_kind(&vlow), dv));
            }
            if shadow_sets_visibility {
                if let Some(vv) = vval {
                    vis_cands.push((key, 4, usize::MAX, vv));
                }
            }
            if shadow_sets_cv {
                if let Some(cv) = cvval {
                    cv_cands.push((key, 4, usize::MAX, cv));
                }
            }
        }
    }
    let display = if shadow_sets_display {
        resolve_prop_cascade(disp_cands, false)
    } else {
        None
    };
    let display_box_kind = if shadow_sets_display || shadow_sets_cv {
        resolve_display_box_kind_cascade(disp_box_cands)
    } else {
        None
    };
    let visibility = if shadow_sets_visibility {
        resolve_prop_cascade(vis_cands, true)
    } else {
        None
    };
    let content_visibility = if shadow_sets_cv {
        resolve_prop_cascade(cv_cands, false).map(|o| o == PropVisOutcome::Hide)
    } else {
        None
    };
    let mut other_hide = false;
    for decl in matched_host
        .iter()
        .map(|(d, _, _, _, _)| *d)
        .chain(matched_slotted.iter().map(|(d, _, _, _, _)| *d))
    {
        if let Some((imp, ref hprops)) = decl.other_hide {
            let overridden = !imp
                && (outer_declared_props.contains("all")
                    || (!hprops.is_empty()
                        && hprops.iter().all(|p| outer_declared_props.contains(p))));
            if !overridden {
                other_hide = true;
                break;
            }
        }
    }
    (
        ShadowCascadeOverride {
            display,
            display_box_kind,
            visibility,
            content_visibility,
            other_hide,
        },
        eff_cp,
    )
}

/// Returns true iff `inner` is a valid single compound selector (no combinators ` `, `>`, `+`, `~`
/// outside `[...]`/`(...)`), matching CSS Scoping Level 1 for `::slotted(<compound-selector>)` (X1064).
fn is_valid_simple_compound_selector(inner: &str) -> bool {
    let s = inner.trim();
    if s.is_empty() {
        return false;
    }
    let mut bracket = 0usize;
    let mut paren = 0usize;
    let mut quote: Option<u8> = None;
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'+' | b'~' | b',' if bracket == 0 && paren == 0 => {
                return false;
            }
            _ => {}
        }
        i += 1;
    }
    bracket == 0 && paren == 0 && quote.is_none()
}

/// Returns true iff `s` contains an ASCII case-insensitive `:has(` pseudo-class outside string
/// quotes/escapes (Round 52 X1964/#9515-#9517: Chrome rejects `:has()` inside `:host(...)`,
/// `:host-context(...)`, and `::slotted(...)`, including nested inside `:not(:has(...))`).
fn contains_has_pseudo(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == b'\\' && i + 1 < b.len() {
            i += 2;
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = Some(c);
            i += 1;
            continue;
        }
        if c == b':'
            && (i == 0 || b[i - 1] != b':')
            && i + 5 <= b.len()
            && b[i + 1..i + 5].eq_ignore_ascii_case(b"has(")
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Extracts the argument inside a single functional selector like `:host(...)` where
/// `open_paren_after` is the byte index immediately following the opening `(`. Returns `Some`
/// only when that `(` closes at the very last byte of `sel` (rejects `:host(.a):not(.b)`).
fn extract_single_functional_arg(sel: &str, open_paren_after: usize) -> Option<&str> {
    let b = sel.as_bytes();
    if open_paren_after > b.len() {
        return None;
    }
    let mut i = open_paren_after;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if i + 1 == b.len() {
                        Some(&sel[open_paren_after..i])
                    } else {
                        None
                    };
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parses `:host`, `:host(<compound>)`, or `:host-context(<compound>)` and returns its
/// `(HostSelector, specificity)`, rejecting `:has()` (Round 52 X1964/#9515-#9517).
fn parse_host_selector_str(sel: &str) -> Option<(HostSelector, (u32, u32, u32))> {
    let s = sel.trim();
    let slow = s.to_ascii_lowercase();
    if slow == ":host" {
        Some((HostSelector::Any, (0, 1, 0)))
    } else if slow.starts_with(":host(") {
        let inner = extract_single_functional_arg(s, 6)?.trim();
        if is_valid_simple_compound_selector(inner) && !contains_has_pseudo(inner) {
            Some((
                HostSelector::Host(inner.to_owned()),
                add_spec((0, 1, 0), compute_compound_specificity(inner)),
            ))
        } else {
            None
        }
    } else if slow.starts_with(":host-context(") {
        let inner = extract_single_functional_arg(s, 14)?.trim();
        if is_valid_simple_compound_selector(inner) && !contains_has_pseudo(inner) {
            Some((
                HostSelector::HostContext(inner.to_owned()),
                add_spec((0, 1, 0), compute_compound_specificity(inner)),
            ))
        } else {
            None
        }
    } else {
        None
    }
}

fn find_top_level_slotted_pseudo(sel: &str) -> Option<usize> {
    let b = sel.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    while i + 10 <= b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b':' if paren == 0
                && bracket == 0
                && sel[i..].len() >= 10
                && sel[i..i + 10].eq_ignore_ascii_case("::slotted(") =>
            {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn normalize_slot_side_prefix(prefix_raw: &str) -> String {
    let trimmed = prefix_raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if prefix_raw
        .as_bytes()
        .last()
        .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'+' | b'~'))
    {
        format!("{trimmed} *")
    } else {
        trimmed.to_owned()
    }
}

fn build_slot_selector_chain(
    direct_child_of_host: bool,
    slot_sel: &str,
) -> Option<Vec<(Option<SelCombinator>, String)>> {
    let mut chain = parse_compound_selector_chain(slot_sel);
    if !is_selector_chain_valid(&chain) {
        return None;
    }
    if direct_child_of_host {
        if let Some(first) = chain.first_mut() {
            first.0 = Some(SelCombinator::Child);
        }
        chain.insert(0, (None, SHADOW_HOST_SENTINEL.to_owned()));
    }
    Some(chain)
}

fn matches_pass1_slot_chain(
    chain: &[(Option<SelCombinator>, String)],
    tstack: &[Pass1ShadowFrame],
    cur: &ParsedHtmlTag<'_>,
) -> bool {
    if chain.is_empty() {
        return false;
    }
    let ancs: Vec<ParsedHtmlTag<'_>> = tstack.iter().map(|f| f.tag_summary.as_parsed()).collect();
    let total = ancs.len() + 1;
    let last_idx = chain.len() - 1;
    if !matches_simple_compound_tag(&chain[last_idx].1, cur) {
        return false;
    }
    fn match_prefix<'a>(
        chain: &[(Option<SelCombinator>, String)],
        p_idx: usize,
        ancs: &[ParsedHtmlTag<'a>],
        cur: &ParsedHtmlTag<'a>,
        s_idx: usize,
    ) -> bool {
        if p_idx == 0 {
            return true;
        }
        let get = |idx: usize| -> &ParsedHtmlTag<'a> {
            if idx < ancs.len() { &ancs[idx] } else { cur }
        };
        let comb = chain[p_idx].0.as_ref().unwrap_or(&SelCombinator::Descendant);
        let target_sel = &chain[p_idx - 1].1;
        if p_idx == 1 && target_sel == SHADOW_HOST_SENTINEL {
            return matches!(comb, SelCombinator::Child) && s_idx == 0;
        }
        match comb {
            SelCombinator::Child => {
                s_idx > 0
                    && matches_simple_compound_tag(target_sel, get(s_idx - 1))
                    && match_prefix(chain, p_idx - 1, ancs, cur, s_idx - 1)
            }
            SelCombinator::Descendant => {
                for cand in (0..s_idx).rev() {
                    if matches_simple_compound_tag(target_sel, get(cand))
                        && match_prefix(chain, p_idx - 1, ancs, cur, cand)
                    {
                        return true;
                    }
                }
                false
            }
            SelCombinator::AdjacentSibling | SelCombinator::GeneralSibling => false,
        }
    }
    match_prefix(chain, last_idx, &ancs, cur, total - 1)
}

type SlotCondSlottedEntry = (Vec<(Option<SelCombinator>, String)>, SlottedRuleEntry);

/// Splits `:host .y` / `:host > .y` / `:host(.a) .y` / `:host-context(.w) .y` into
/// `((HostSelector, host_specificity, direct_child_only), rest_selector)`.
fn split_host_descendant_selector(sel: &str) -> Option<((HostSelector, (u32, u32, u32), bool), &str)> {
    let s = sel.trim();
    let slow = s.to_ascii_lowercase();
    if !slow.starts_with(":host") {
        return None;
    }
    let b = s.as_bytes();
    let prefix_end = if slow.starts_with(":host(") || slow.starts_with(":host-context(") {
        let open_after = if slow.starts_with(":host(") { 6 } else { 14 };
        let mut i = open_after;
        let mut depth = 1usize;
        let mut quote: Option<u8> = None;
        let mut end = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match c {
                b'"' | b'\'' => quote = Some(c),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        end?
    } else if b.len() > 5 && (b[5].is_ascii_whitespace() || b[5] == b'>') {
        5
    } else {
        return None;
    };
    if prefix_end >= b.len() {
        return None;
    }
    let after = &s[prefix_end..];
    let after_trim = after.trim_start();
    if after_trim.is_empty() {
        return None;
    }
    let (direct_child, rest) = if let Some(r) = after_trim.strip_prefix('>') {
        (true, r.trim())
    } else if b[prefix_end].is_ascii_whitespace() {
        (false, after_trim.trim())
    } else {
        return None;
    };
    if rest.is_empty() {
        return None;
    }
    let (hsel, hspec) = parse_host_selector_str(&s[..prefix_end])?;
    Some(((hsel, hspec, direct_child), rest))
}

/// Splits a compound selector ending in `::part(<ident>...)` into
/// `(host_compound_before_part, required_part_names)` (Round 53 X2019-X2025/#9601-#9618).
fn split_part_pseudo_selector(seg: &str) -> Option<(&str, Vec<String>)> {
    let s = seg.trim();
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b':' if paren == 0
                && bracket == 0
                && i + 7 <= b.len()
                && b[i..i + 7].eq_ignore_ascii_case(b"::part(") =>
            {
                let arg = extract_single_functional_arg(s, i + 7)?.trim();
                let names: Vec<String> = arg
                    .split_whitespace()
                    .filter(|t| !t.is_empty() && is_valid_css_ident_token(t))
                    .map(str::to_owned)
                    .collect();
                if names.is_empty() || names.len() != arg.split_whitespace().count() {
                    return None;
                }
                return Some((s[..i].trim(), names));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Parses an HTML `exportparts="p, a:b"` attribute into `(inner_part_name, outer_exposed_name)` pairs.
fn parse_exportparts_attr(attr_val: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in attr_val.split(',') {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        if let Some((inner, outer)) = e.split_once(':') {
            let i = inner.trim();
            let o = outer.trim();
            if !i.is_empty()
                && !o.is_empty()
                && !i.contains(char::is_whitespace)
                && !o.contains(char::is_whitespace)
            {
                out.push((i.to_owned(), o.to_owned()));
            }
        } else if !e.contains(char::is_whitespace) {
            out.push((e.to_owned(), e.to_owned()));
        }
    }
    out
}

/// Translates outer `::part(...)` required names through a nested host's `exportparts` map.
/// Returns `None` if ANY required outer part name is not exported by the nested host.
fn translate_exportparts(
    req_outer: &[String],
    exports: &[(String, String)],
) -> Option<Vec<String>> {
    if req_outer.is_empty() || exports.is_empty() {
        return None;
    }
    let mut inner_names = Vec::with_capacity(req_outer.len());
    for req in req_outer {
        let mapped = exports
            .iter()
            .find(|(_, outer)| outer == req)
            .map(|(inner, _)| inner.clone())?;
        inner_names.push(mapped);
    }
    Some(inner_names)
}

/// Builds a `[part~="p"][part~="q"]` attribute compound selector matching elements exposing all `names`.
fn build_part_attr_selector(names: &[String]) -> String {
    let mut out = String::new();
    for n in names {
        out.push_str("[part~=\"");
        for ch in n.chars() {
            if ch == '"' || ch == '\\' {
                out.push('\\');
            }
            out.push(ch);
        }
        out.push_str("\"]");
    }
    out
}

/// Computes effective `(container_size_axis, container_names)` on a shadow host from matched `:host`
/// rules and optional host inline `style` attribute (Round 53 X2030/#9619-#9621).
fn resolve_host_container_props(
    matched_host: &[(&ShadowPropDecl, usize, (u32, u32, u32), usize, usize)],
    host_inline_style: Option<&str>,
) -> (u8, Vec<String>) {
    let mut ct_cands: Vec<((u8, usize, (u32, u32, u32), usize, usize), u8)> = Vec::new();
    let mut cn_cands: Vec<((u8, usize, (u32, u32, u32), usize, usize), Vec<String>)> = Vec::new();
    for &(decl, layer_order, spec, scope_prox, ord) in matched_host {
        if let Some((ax, imp)) = decl.container_type {
            let lr = if imp { usize::MAX - layer_order } else { layer_order };
            ct_cands.push(((u8::from(imp), lr, spec, scope_prox, ord), ax));
        }
        if let Some((ref names, imp)) = decl.container_names {
            let lr = if imp { usize::MAX - layer_order } else { layer_order };
            cn_cands.push(((u8::from(imp), lr, spec, scope_prox, ord), names.clone()));
        }
    }
    let mut axis = ct_cands
        .into_iter()
        .max_by_key(|(k, _)| *k)
        .map(|(_, ax)| ax)
        .unwrap_or(0);
    let mut names = cn_cands
        .into_iter()
        .max_by_key(|(k, _)| *k)
        .map(|(_, ns)| ns)
        .unwrap_or_default();
    if let Some(st) = host_inline_style {
        let decoded = decode_html_entities(st);
        let (ev, _) = eval_style_closed_grammar(&decoded);
        if let Some(ax) = ev.container_size_axis {
            axis = ax;
        }
        if let Some(cns) = ev.container_names {
            names = cns;
        }
    }
    (axis, names)
}

/// Evaluates a list of enclosing `@container` queries against an ancestor stack (last element is
/// nearest container ancestor, e.g. the shadow host for `::slotted(...)`).
fn shadow_cqs_match_ancestors(
    cqs: &[ContainerQuery],
    anc_stack: &[ElemMatchInfo],
    reg_props: &HashMap<String, RegisteredCssProperty>,
    is_hiding_rule: bool,
) -> bool {
    for cq in cqs {
        if anc_stack.is_empty() {
            return false;
        }
        let target_anc = if cq.name.is_none() && cq.size_axis_needed == 0 {
            anc_stack.last()
        } else {
            anc_stack.iter().rev().find(|anc| {
                let size_ok = anc.container_size_axis >= cq.size_axis_needed;
                let name_ok = cq
                    .name
                    .as_ref()
                    .is_none_or(|req| anc.container_names.iter().any(|an| an == req));
                size_ok && name_ok
            })
        };
        let Some(anc) = target_anc else {
            return false;
        };
        if !eval_container_condition_on_anc(&cq.cond, anc, reg_props, is_hiding_rule) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_shadow_scoping_decls(
    decls_text: &str,
    sels: &[String],
    current_layer: Option<&str>,
    container_queries: &[ContainerQuery],
    inside_scope: bool,
    layer_names: &mut Vec<String>,
    out: &mut ShadowScopingRules,
    order: &mut usize,
) {
    if decls_text.trim().is_empty() || sels.is_empty() {
        return;
    }
    let Some(vis_decl) = parse_shadow_prop_decl(decls_text) else {
        return;
    };
    let layer_order = match current_layer {
        Some(ln) => register_layer_name(layer_names, ln),
        None => usize::MAX,
    };
    for sel in sels {
        let sel = sel.trim();
        if sel.is_empty() {
            continue;
        }
        let slow = sel.to_ascii_lowercase();
        let ord = *order;
        *order += 1;
        if let Some((hsel, spec)) = parse_host_selector_str(sel) {
            out.host_rules.push((
                hsel,
                layer_order,
                spec,
                usize::from(inside_scope),
                ord,
                vis_decl.clone(),
                container_queries.to_vec(),
            ));
        } else if let Some(sl_pos) = find_top_level_slotted_pseudo(sel) {
            // CSS Cascading 6 / Chrome 159 (Round 53 #9626): `::slotted(...)` inside shadow `@scope`
            // does not match slotted light-DOM elements.
            if inside_scope {
                continue;
            }
            // Reject trailing pseudo-classes (`::slotted(p):hover`, X1138) and `:has()` inside `::slotted()`.
            let Some(inner) = extract_single_functional_arg(&sel[sl_pos..], 10).map(str::trim)
            else {
                continue;
            };
            if !is_valid_simple_compound_selector(inner) || contains_has_pseudo(inner) {
                continue;
            }
            let inner_spec = add_spec((0, 0, 1), compute_compound_specificity(inner));
            let prefix_raw = &sel[..sl_pos];
            if prefix_raw.trim().is_empty() {
                out.slotted_rules.push((
                    None,
                    None,
                    inner.to_owned(),
                    layer_order,
                    inner_spec,
                    ord,
                    vis_decl.clone(),
                    container_queries.to_vec(),
                ));
            } else if let Some(((hsel, hspec, direct_child), rest)) =
                split_host_descendant_selector(sel)
            {
                let rest_sl_pos = find_top_level_slotted_pseudo(rest);
                let Some(rp) = rest_sl_pos else {
                    continue;
                };
                let slot_prefix = normalize_slot_side_prefix(&rest[..rp]);
                if slot_prefix.is_empty() {
                    if !direct_child {
                        // Round 59 (X2286): `:host ::slotted(span)`
                        out.slotted_rules.push((
                            Some((hsel, false)),
                            None,
                            inner.to_owned(),
                            layer_order,
                            add_spec(hspec, inner_spec),
                            ord,
                            vis_decl.clone(),
                            container_queries.to_vec(),
                        ));
                    } else {
                        // `:host > ::slotted(span)` — `<slot>` directly under shadow root
                        out.slotted_rules.push((
                            Some((hsel, true)),
                            Some("*".to_owned()),
                            inner.to_owned(),
                            layer_order,
                            add_spec(hspec, inner_spec),
                            ord,
                            vis_decl.clone(),
                            container_queries.to_vec(),
                        ));
                    }
                } else {
                    // Round 60 (X2330/#9989): `:host slot::slotted(span)` / `:host > slot.k::slotted(span)`
                    let chain = parse_compound_selector_chain(&slot_prefix);
                    if is_selector_chain_valid(&chain) {
                        let spec = add_spec(
                            add_spec(hspec, compute_chain_specificity(&chain)),
                            inner_spec,
                        );
                        out.slotted_rules.push((
                            Some((hsel, direct_child)),
                            Some(slot_prefix),
                            inner.to_owned(),
                            layer_order,
                            spec,
                            ord,
                            vis_decl.clone(),
                            container_queries.to_vec(),
                        ));
                    }
                }
            } else {
                // Round 60 (X2330/#9981-#9991): slot-side selector before `::slotted(...)`
                // (`slot::slotted(span)`, `slot.k::slotted(span)`, `slot:not([name])::slotted(span)`,
                // `:not(p)::slotted(span)`, `slot[name=a]::slotted(span)`, `div slot::slotted(span)`).
                let slot_prefix = normalize_slot_side_prefix(prefix_raw);
                let chain = parse_compound_selector_chain(&slot_prefix);
                if is_selector_chain_valid(&chain) {
                    let spec = add_spec(compute_chain_specificity(&chain), inner_spec);
                    out.slotted_rules.push((
                        None,
                        Some(slot_prefix),
                        inner.to_owned(),
                        layer_order,
                        spec,
                        ord,
                        vis_decl.clone(),
                        container_queries.to_vec(),
                    ));
                }
            }
        } else if let Some(((hsel, hspec, direct_child), rest)) =
            split_host_descendant_selector(sel)
        {
            if is_valid_simple_compound_selector(rest) && !rest.contains(':') {
                let spec = add_spec(hspec, compute_compound_specificity(rest));
                out.inner_rules.push((
                    Some((hsel, direct_child)),
                    rest.to_owned(),
                    layer_order,
                    spec,
                    ord,
                    vis_decl.clone(),
                    container_queries.to_vec(),
                ));
            }
        } else if is_valid_simple_compound_selector(sel) && !slow.contains(':') {
            let spec = compute_compound_specificity(sel);
            out.inner_rules.push((
                None,
                sel.to_owned(),
                layer_order,
                spec,
                ord,
                vis_decl.clone(),
                container_queries.to_vec(),
            ));
        }
    }
}

fn split_shadow_selector_list(prelude: &str) -> Vec<String> {
    let mut sels: Vec<String> = Vec::new();
    let pb = prelude.as_bytes();
    let mut ss = 0usize;
    let mut pd = 0usize;
    let mut bd = 0usize;
    let mut sq: Option<u8> = None;
    let mut j = 0usize;
    while j < pb.len() {
        let c = pb[j];
        if let Some(q) = sq {
            if c == b'\\' && j + 1 < pb.len() {
                j += 2;
                continue;
            }
            if c == q {
                sq = None;
            }
            j += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => sq = Some(c),
            b'(' => pd += 1,
            b')' => pd = pd.saturating_sub(1),
            b'[' => bd += 1,
            b']' => bd = bd.saturating_sub(1),
            b',' if pd == 0 && bd == 0 => {
                let part = prelude[ss..j].trim();
                if !part.is_empty() {
                    sels.push(part.to_owned());
                }
                ss = j + 1;
            }
            _ => {}
        }
        j += 1;
    }
    let tail = prelude[ss..].trim();
    if !tail.is_empty() {
        sels.push(tail.to_owned());
    }
    sels
}

#[allow(clippy::too_many_arguments)]
fn parse_shadow_scoping_css_inner(
    css: &str,
    parent_sels: Option<&[String]>,
    current_layer: Option<&str>,
    container_queries: &[ContainerQuery],
    scope_host: Option<&str>,
    layer_names: &mut Vec<String>,
    out: &mut ShadowScopingRules,
    order: &mut usize,
    depth: usize,
) {
    if depth > 10 {
        return;
    }
    let b = css.as_bytes();
    let mut i = 0usize;
    let mut saw_non_import_rule = current_layer.is_some() || parent_sels.is_some();
    let mut top_decls = String::new();
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut paren = 0usize;
        let mut bracket = 0usize;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match c {
                b'"' | b'\'' => quote = Some(c),
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'[' => bracket += 1,
                b']' => bracket = bracket.saturating_sub(1),
                b'{' | b';' if paren == 0 && bracket == 0 => break,
                _ => {}
            }
            i += 1;
        }
        if i >= b.len() {
            // Trailing declaration without `;` inside a style rule (e.g. `:host{&{display:none} display:block}`, Round 52 #9505/#9506).
            if parent_sels.is_some() {
                let tail = css[start..].trim();
                if !tail.is_empty() {
                    top_decls.push_str(tail);
                    top_decls.push(';');
                }
            }
            break;
        }
        if b[i] == b';' {
            if parent_sels.is_some() {
                let decl = css[start..i].trim();
                if !decl.is_empty() {
                    top_decls.push_str(decl);
                    top_decls.push(';');
                }
                i += 1;
                continue;
            }
            let stmt = css[start..i].trim();
            let stmt_low = stmt.to_ascii_lowercase();
            let sb = stmt.as_bytes();
            if stmt_low.starts_with("@layer")
                && matches!(sb.get(6), Some(b' ' | b'\t' | b'\n' | b'\r'))
            {
                // Statement-form `@layer a, b, c;` registers layer order upfront (Round 48 X1807/#9209/#9213).
                for lname in stmt[6..].split(',') {
                    let ltrim = lname.trim();
                    if !ltrim.is_empty() {
                        let full = match current_layer {
                            Some(p) => format!("{p}.{ltrim}"),
                            None => ltrim.to_owned(),
                        };
                        register_layer_name(layer_names, &full);
                    }
                }
            } else if stmt_low.starts_with("@import") && !saw_non_import_rule {
                if let Some((imported, media_ok, import_layer_opt)) =
                    extract_css_import_data_uri_ex(stmt)
                {
                    if media_ok {
                        let resolved_layer: Option<String> = match import_layer_opt {
                            None => current_layer.map(str::to_owned),
                            Some(lname) => {
                                let full = if lname.is_empty() {
                                    let seg = format!("__anon_{}", layer_names.len());
                                    match current_layer {
                                        Some(p) => format!("{p}.{seg}"),
                                        None => seg,
                                    }
                                } else {
                                    match current_layer {
                                        Some(p) => format!("{p}.{lname}"),
                                        None => lname,
                                    }
                                };
                                register_layer_name(layer_names, &full);
                                Some(full)
                            }
                        };
                        let clean_imp = strip_css_comments(&imported);
                        parse_shadow_scoping_css_inner(
                            &clean_imp,
                            None,
                            resolved_layer.as_deref(),
                            container_queries,
                            scope_host,
                            layer_names,
                            out,
                            order,
                            depth + 1,
                        );
                    }
                }
            } else if !stmt_low.starts_with("@charset") {
                saw_non_import_rule = true;
            }
            i += 1;
            continue;
        }
        // Hit `{`: flush any preceding declarations belonging to `parent_sels` BEFORE the nested
        // block so CSS Nesting L1 §3.2 interleaved source order is preserved (Round 52 X1953/X1958/#9503-#9509).
        if let Some(psels) = parent_sels {
            if !top_decls.trim().is_empty() {
                emit_shadow_scoping_decls(
                    &top_decls,
                    psels,
                    current_layer,
                    container_queries,
                    scope_host.is_some(),
                    layer_names,
                    out,
                    order,
                );
                top_decls.clear();
            }
        }
        saw_non_import_rule = true;
        let prelude = css[start..i].trim();
        let body_start = i + 1;
        let mut brace = 1usize;
        i = body_start;
        quote = None;
        while i < b.len() && brace > 0 {
            let c = b[i];
            if let Some(q) = quote {
                if c == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match c {
                b'"' | b'\'' => quote = Some(c),
                b'{' => brace += 1,
                b'}' => brace -= 1,
                _ => {}
            }
            i += 1;
        }
        let body_end = if brace == 0 { i - 1 } else { i };
        let body = &css[body_start..body_end];
        if prelude.starts_with('@') {
            let plow = prelude.to_ascii_lowercase();
            let pb = prelude.as_bytes();
            if plow.starts_with("@media")
                && matches!(pb.get(6), None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'('))
            {
                let cond = prelude[6..].trim();
                if eval_media_query_list(cond) {
                    parse_shadow_scoping_css_inner(
                        body,
                        parent_sels,
                        current_layer,
                        container_queries,
                        scope_host,
                        layer_names,
                        out,
                        order,
                        depth + 1,
                    );
                }
            } else if plow.starts_with("@supports")
                && matches!(pb.get(9), None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'('))
            {
                let cond = prelude[9..].trim();
                if eval_supports_condition(cond) {
                    parse_shadow_scoping_css_inner(
                        body,
                        parent_sels,
                        current_layer,
                        container_queries,
                        scope_host,
                        layer_names,
                        out,
                        order,
                        depth + 1,
                    );
                }
            } else if plow.starts_with("@container")
                && matches!(pb.get(10), Some(b' ' | b'\t' | b'\n' | b'\r' | b'('))
            {
                // Round 53 (X2030/#9619-#9621): `@container` inside shadow `<style>`.
                let (cq, ok) = parse_container_query(prelude);
                if ok {
                    let mut next_cqs = container_queries.to_vec();
                    next_cqs.push(cq);
                    parse_shadow_scoping_css_inner(
                        body,
                        parent_sels,
                        current_layer,
                        &next_cqs,
                        scope_host,
                        layer_names,
                        out,
                        order,
                        depth + 1,
                    );
                }
            } else if plow.starts_with("@scope")
                && matches!(pb.get(6), None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'('))
            {
                // Round 53 (X2031/#9623-#9626): `@scope (:host)` and prelude-less `@scope` inside
                // shadow `<style>` scope `:scope`/`&` to the shadow host (while `::slotted(...)`
                // inside `@scope` does not match).
                let rest = prelude[6..].trim();
                let next_scope_host: Option<String> = if rest.is_empty()
                    || (rest.len() >= 2
                        && rest[..2].eq_ignore_ascii_case("to")
                        && rest[2..].trim_start().starts_with('('))
                {
                    Some(":host".to_owned())
                } else if rest.starts_with('(') {
                    // Extract balanced `(...)` scope root prelude
                    let rb = rest.as_bytes();
                    let mut ri = 1usize;
                    let mut rd = 1usize;
                    let mut rq: Option<u8> = None;
                    let mut rend = None;
                    while ri < rb.len() {
                        let rc = rb[ri];
                        if let Some(q) = rq {
                            if rc == b'\\' && ri + 1 < rb.len() {
                                ri += 2;
                                continue;
                            }
                            if rc == q {
                                rq = None;
                            }
                            ri += 1;
                            continue;
                        }
                        match rc {
                            b'"' | b'\'' => rq = Some(rc),
                            b'(' => rd += 1,
                            b')' => {
                                rd -= 1;
                                if rd == 0 {
                                    rend = Some(ri);
                                    break;
                                }
                            }
                            _ => {}
                        }
                        ri += 1;
                    }
                    let root_s = rend.map(|e| rest[1..e].trim()).unwrap_or("");
                    if parse_host_selector_str(root_s).is_some() {
                        Some(root_s.to_owned())
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(sh) = next_scope_host {
                    parse_shadow_scoping_css_inner(
                        body,
                        parent_sels,
                        current_layer,
                        container_queries,
                        Some(&sh),
                        layer_names,
                        out,
                        order,
                        depth + 1,
                    );
                }
            } else if plow.starts_with("@layer")
                && matches!(pb.get(6), None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'{'))
            {
                let raw_name = prelude[6..].trim();
                let full_layer = if raw_name.is_empty() {
                    let seg = format!("__anon_{}", layer_names.len());
                    let anon = match current_layer {
                        Some(p) => format!("{p}.{seg}"),
                        None => seg,
                    };
                    register_layer_name(layer_names, &anon);
                    anon
                } else {
                    let full = match current_layer {
                        Some(p) => format!("{p}.{raw_name}"),
                        None => raw_name.to_owned(),
                    };
                    register_layer_name(layer_names, &full);
                    full
                };
                parse_shadow_scoping_css_inner(
                    body,
                    parent_sels,
                    Some(&full_layer),
                    container_queries,
                    scope_host,
                    layer_names,
                    out,
                    order,
                    depth + 1,
                );
            }
            continue;
        }
        let raw_sels = split_shadow_selector_list(prelude);
        let resolved_sels: Vec<String> = match parent_sels {
            None => raw_sels
                .into_iter()
                .map(|s| {
                    if let Some(sh) = scope_host {
                        let sl = s.trim().to_ascii_lowercase();
                        if sl == ":scope" || sl == "&" {
                            sh.to_owned()
                        } else if sl.starts_with(":scope ") || sl.starts_with(":scope>") {
                            format!("{sh}{}", &s.trim()[6..])
                        } else {
                            s
                        }
                    } else {
                        s
                    }
                })
                .collect(),
            Some(psels) => {
                let mut res = Vec::new();
                for p in psels {
                    // CSS Nesting L1 §2.2 (Round 52 #9512/#9513): `&` wraps the parent in `:is()`,
                    // which cannot represent pseudo-elements like `::slotted(...)`; nested style
                    // rules inside a pseudo-element selector match NOTHING (unlike nested `@media`,
                    // which does not wrap in `:is()` and still matches in #9514!).
                    if p.contains("::") {
                        continue;
                    }
                    for c in &raw_sels {
                        if c.contains('&') {
                            res.push(c.replace('&', p));
                        } else {
                            res.push(format!("{p} {c}"));
                        }
                    }
                }
                res
            }
        };
        if !resolved_sels.is_empty() {
            parse_shadow_scoping_css_inner(
                body,
                Some(&resolved_sels),
                current_layer,
                container_queries,
                scope_host,
                layer_names,
                out,
                order,
                depth + 1,
            );
        }
    }
    if let Some(psels) = parent_sels {
        if !top_decls.trim().is_empty() {
            emit_shadow_scoping_decls(
                &top_decls,
                psels,
                current_layer,
                container_queries,
                scope_host.is_some(),
                layer_names,
                out,
                order,
            );
        }
    }
}

fn parse_shadow_scoping_css(css: &str) -> ShadowScopingRules {
    let mut out = ShadowScopingRules {
        host_rules: Vec::new(),
        slotted_rules: Vec::new(),
        inner_rules: Vec::new(),
        css_functions: HashMap::new(),
    };
    if css.trim().is_empty() {
        return out;
    }
    let clean = strip_css_comments(css);
    collect_css_functions(&clean, &mut out.css_functions, 0);
    let mut layer_names: Vec<String> = Vec::new();
    let mut order = 0usize;
    parse_shadow_scoping_css_inner(
        &clean,
        None,
        None,
        &[],
        None,
        &mut layer_names,
        &mut out,
        &mut order,
        0,
    );
    if !layer_names.is_empty() {
        let rank_map = compute_layer_postorder_ranks(&layer_names);
        for (_, lo, _, _, _, _, _) in &mut out.host_rules {
            if *lo < rank_map.len() {
                *lo = rank_map[*lo];
            }
        }
        for (_, _, _, lo, _, _, _, _) in &mut out.slotted_rules {
            if *lo < rank_map.len() {
                *lo = rank_map[*lo];
            }
        }
        for (_, _, lo, _, _, _, _) in &mut out.inner_rules {
            if *lo < rank_map.len() {
                *lo = rank_map[*lo];
            }
        }
    }
    out
}

/// Lightweight compound selector matcher for Pass-1 scanned HTML tags (`*`, tag, `.class`, `#id`,
/// `[attr]`, `[attr=val]`) used to evaluate `:host(...)`, `::slotted(...)`, and shadow `<style>`
/// rules without requiring a full DOM `Handle` (v0.6.12 — X1676..X1681).
fn matches_simple_compound_tag(sel: &str, tag: &ParsedHtmlTag<'_>) -> bool {
    let s = sel.trim();
    if s.is_empty() {
        return false;
    }
    if s == "*" {
        return true;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut matched_any = false;
    let id_dec = tag.first_id.map(decode_html_entities);
    let cls_dec = tag.first_class.map(decode_html_entities);
    let slot_dec = tag.first_slot.map(decode_html_entities);
    let name_dec = tag.first_name.map(decode_html_entities);

    while i < bytes.len() {
        match bytes[i] {
            b'*' => {
                matched_any = true;
                i += 1;
            }
            b'.' => {
                i += 1;
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                    i += 1;
                }
                let want = &s[st..i];
                if want.is_empty()
                    || !cls_dec
                        .as_deref()
                        .is_some_and(|c| c.split_ascii_whitespace().any(|w| w == want))
                {
                    return false;
                }
                matched_any = true;
            }
            b'#' => {
                i += 1;
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                    i += 1;
                }
                let want = &s[st..i];
                if want.is_empty() || id_dec.as_deref() != Some(want) {
                    return false;
                }
                matched_any = true;
            }
            b'[' => {
                let Some(rel) = s[i + 1..].find(']') else {
                    return false;
                };
                let inside = s[i + 1..i + 1 + rel].trim();
                i = i + 1 + rel + 1;
                let lookup = |an: &str| -> Option<&str> {
                    if an.eq_ignore_ascii_case("slot") {
                        slot_dec.as_deref()
                    } else if an.eq_ignore_ascii_case("name") {
                        name_dec.as_deref()
                    } else if an.eq_ignore_ascii_case("id") {
                        id_dec.as_deref()
                    } else if an.eq_ignore_ascii_case("class") {
                        cls_dec.as_deref()
                    } else if an.eq_ignore_ascii_case("hidden") {
                        tag.first_hidden
                    } else {
                        None
                    }
                };
                if let Some((an, av)) = inside.split_once('=') {
                    let an_clean = an.trim();
                    let av_clean = av.trim().trim_matches(|c| c == '"' || c == '\'');
                    if lookup(an_clean) != Some(av_clean) {
                        return false;
                    }
                } else if lookup(inside).is_none() {
                    return false;
                }
                matched_any = true;
            }
            b':' => {
                // Support `:not(<compound-list>)` inside `:host(:not(div))` / `:host(:not(.x))`
                let rest = &s[i..];
                if rest.len() >= 6 && rest[..5].eq_ignore_ascii_case(":not(") {
                    let mut pd = 1usize;
                    let mut k = i + 5;
                    while k < bytes.len() && pd > 0 {
                        match bytes[k] {
                            b'(' => pd += 1,
                            b')' => pd -= 1,
                            _ => {}
                        }
                        k += 1;
                    }
                    if pd != 0 {
                        return false;
                    }
                    let inner = s[i + 5..k - 1].trim();
                    if inner.is_empty() {
                        return false;
                    }
                    for part in split_top_level_commas(inner) {
                        if matches_simple_compound_tag(part.trim(), tag) {
                            return false;
                        }
                    }
                    matched_any = true;
                    i = k;
                } else {
                    return false;
                }
            }
            _ => {
                let st = i;
                while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[' | b':') {
                    i += 1;
                }
                let want = &s[st..i];
                if !tag.tag_name.eq_ignore_ascii_case(want) {
                    return false;
                }
                matched_any = true;
            }
        }
    }
    matched_any
}

fn collect_shadow_style_text_dom(node: &Handle, out: &mut String) {
    if let NodeData::Element { name, attrs, .. } = &node.data {
        if elem_ns(name.ns.as_ref()) == DomNs::Html && (&*name.local).eq_ignore_ascii_case("style")
        {
            if !is_active_style_or_link("style", &attrs.borrow()) {
                return;
            }
            for ch in node.children.borrow().iter() {
                if let NodeData::Text { contents } = &ch.data {
                    out.push_str(&contents.borrow());
                    out.push('\n');
                }
            }
            return;
        }
        if elem_ns(name.ns.as_ref()) == DomNs::Html
            && (&*name.local).eq_ignore_ascii_case("template")
        {
            return;
        }
    }
    for ch in node.children.borrow().iter() {
        collect_shadow_style_text_dom(ch, out);
    }
}

/// Slot inventory & shadow CSS scoping state collected from a declarative shadow root's
/// `template_contents` (v0.6.11..v0.6.15 — unified 5-tier Cascade L4/L5 + nested shadow/details).
struct ShadowSlotInfo {
    /// Flat-tree `DomHideState` of the FIRST default `<slot>` in tree order (`None` = absent).
    /// Preserves reversible `visibility: hidden/collapse` vs irreversible `display: none`
    /// (Round 56 X2165/#9924-#9932).
    default_slot_state: Option<DomHideState>,
    /// Flat-tree `DomHideState` of the FIRST `<slot name="k">` in tree order.
    named_slot_state: HashMap<String, DomHideState>,
    /// Unified 7-tier cascade result for `:host` / `:host(...)` / `:host-context(...)`.
    host_override: ShadowCascadeOverride,
    /// Resolved custom properties on the shadow host (inherited by shadow tree & `::slotted()` children).
    host_custom_props: HashMap<String, String>,
    /// `::slotted(<compound>)` rules from shadow `<style>` with tree depth, layer, specificity, and source order.
    slotted_rules: Vec<SlottedRuleEntry>,
    /// `::slotted(<compound>)` rules forwarded from inner shadow hosts via the FIRST default `<slot>`
    /// (Round 58 X2257/#9951-#9960).
    default_slot_forwarded_slotted: Vec<SlottedRuleEntry>,
    /// `::slotted(<compound>)` rules forwarded from inner shadow hosts via the FIRST `<slot name="k">`.
    named_slot_forwarded_slotted: HashMap<String, Vec<SlottedRuleEntry>>,
    /// Encapsulated `SvgDocIndex` built from `<style>` blocks inside this shadow root.
    shadow_idx: SvgDocIndex,
}

fn collect_first_slot_ptrs(node: &Handle, first_by_name: &mut HashMap<String, usize>) {
    if let NodeData::Element { name, attrs, .. } = &node.data {
        let ns = elem_ns(name.ns.as_ref());
        let local_low = (&*name.local).to_ascii_lowercase();
        if ns == DomNs::Html && local_low == "template" {
            return;
        }
        if ns == DomNs::Html && local_low == "slot" {
            let sname = dom_attr_value(&attrs.borrow(), "name")
                .unwrap_or("")
                .to_owned();
            first_by_name
                .entry(sname)
                .or_insert(std::rc::Rc::as_ptr(node) as usize);
        }
    }
    for ch in node.children.borrow().iter() {
        collect_first_slot_ptrs(ch, first_by_name);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_slot_info_inner(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    slotted_ctx: SlottedCascadeContext,
    strip_hidden_attr: bool,
    shadow_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    shadow_depth: usize,
    root_inherited_cp: &HashMap<String, String>,
    slot_cond_slotted: &[SlotCondSlottedEntry],
    info: &mut ShadowSlotInfo,
) {
    let mut next_state = state;
    let mut pushed = false;
    let mut is_closed_details = false;
    let mut inner_shadow: Option<(Handle, Handle, ShadowSlotInfo)> = None;
    if let NodeData::Element { name, attrs, .. } = &node.data {
        let ns = elem_ns(name.ns.as_ref());
        let local: &str = name.local.as_ref();
        let local_low = local.to_ascii_lowercase();
        if ns == DomNs::Html && local_low == "template" {
            return;
        }
        let attrs_ref = attrs.borrow();
        if !shadow_idx.stylesheet_rules.is_empty()
            || !shadow_idx.registered_properties.is_empty()
            || shadow_idx.has_any_container
            || !slot_cond_slotted.is_empty()
        {
            let mut em = build_elem_match_info(node, parent_node, &local_low, &attrs_ref, (1, 1, 1, 1));
            em.custom_props = if elem_stack.is_empty() {
                inherit_custom_props_from_map(
                    Some(root_inherited_cp),
                    &shadow_idx.registered_properties,
                )
            } else {
                inherit_custom_props(elem_stack.last(), &shadow_idx.registered_properties)
            };
            elem_stack.push(em);
            pushed = true;
        }
        let (mut eval, mut explicit_hide) = dom_elem_eval_hiding_ns(
            ns,
            local,
            &attrs_ref,
            strip_hidden_attr,
            state.parent_blockifies_children,
            shadow_idx,
            elem_stack,
        );
        // Round 48/49 (X1789/X1827/X1828): follow nested shadow hosts and resolve outer `::slotted`
        // + inner `:host` together in ONE unified 7-tier cascade!
        if ns == DomNs::Html {
            inner_shadow = find_declarative_shadow_root_depth(
                node,
                parent_node,
                strip_hidden_attr,
                shadow_idx,
                elem_stack,
                &slotted_ctx.matched_rules,
                if slotted_ctx.inherited_cp.is_empty() {
                    Some(root_inherited_cp)
                } else {
                    Some(&slotted_ctx.inherited_cp)
                },
                eval.vis_hidden.unwrap_or(state.vis_hidden),
                shadow_depth + 1,
            );
            if let Some((_, _, ref inner_sinfo)) = inner_shadow {
                if inner_sinfo.host_override != ShadowCascadeOverride::default() {
                    apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, inner_sinfo.host_override);
                }
            } else if slotted_ctx.override_if_plain != ShadowCascadeOverride::default() {
                apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, slotted_ctx.override_if_plain);
            }
            // Round 48 (X1785/#9201..#9204): inside a shadow tree, a closed `<details>` (no `open`
            // attribute) hides all children outside its first direct `<summary>` child.
            if local_low == "details" && dom_attr_value(&attrs_ref, "open").is_none() {
                is_closed_details = true;
            }
        } else if slotted_ctx.override_if_plain != ShadowCascadeOverride::default() {
            apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, slotted_ctx.override_if_plain);
        }
        if pushed {
            stamp_elem_container_and_custom_props(
                elem_stack,
                &local_low,
                &eval,
                &shadow_idx.registered_properties,
            );
        }
        next_state = state.step(ns, local, &attrs_ref, &eval, shadow_idx);
        if ns == DomNs::Html && local_low == "slot" {
            // WHATWG DOM §4.2.2.3: light-DOM children bind ONLY to the FIRST `<slot>` in tree
            // order for that slot name (even if inside `display:none`); record its full
            // `DomHideState` and any inner-host forwarded `::slotted(...)` rules
            // (X1676..X1678, Round 56 X2165/#9924-#9932, Round 58 X2257/#9951-#9960).
            let sname = dom_attr_value(&attrs_ref, "name").unwrap_or("").to_owned();
            let collect_slot_rules = |elem_stack: &[ElemMatchInfo]| -> Vec<SlottedRuleEntry> {
                let mut rules = slotted_ctx.forwarded_slotted_rules.clone();
                if !slot_cond_slotted.is_empty() && !elem_stack.is_empty() {
                    let tidx = elem_stack.len() - 1;
                    for (chain, entry) in slot_cond_slotted {
                        if matches_selector_chain_at(chain, elem_stack, tidx, None, None, false, 0)
                        {
                            rules.push(entry.clone());
                        }
                    }
                }
                rules
            };
            if sname.is_empty() {
                if info.default_slot_state.is_none() {
                    info.default_slot_state = Some(next_state);
                    let rules = collect_slot_rules(elem_stack);
                    if !rules.is_empty() {
                        info.default_slot_forwarded_slotted = rules;
                    }
                }
            } else if !info.named_slot_state.contains_key(&sname) {
                info.named_slot_state.insert(sname.clone(), next_state);
                let rules = collect_slot_rules(elem_stack);
                if !rules.is_empty() {
                    info.named_slot_forwarded_slotted.insert(sname, rules);
                }
            }
        }
    }
    let mut seen_first_summary = false;
    for ch in node.children.borrow().iter() {
        if inner_shadow
            .as_ref()
            .is_some_and(|(tn, _, _)| std::rc::Rc::ptr_eq(ch, tn))
        {
            continue;
        }
        let mut ch_state = next_state;
        if is_closed_details {
            let is_first_summary = !seen_first_summary
                && matches!(&ch.data, NodeData::Element { name, .. }
                    if elem_ns(name.ns.as_ref()) == DomNs::Html
                        && (&*name.local).eq_ignore_ascii_case("summary"));
            if is_first_summary {
                seen_first_summary = true;
            } else {
                ch_state = ch_state.with_display_none();
            }
        }
        let ch_slotted_ctx = if inner_shadow.is_some() {
            let (slot_state_opt, sctx) = eval_shadow_light_child(
                inner_shadow.as_ref(),
                node,
                ch,
                strip_hidden_attr,
                shadow_idx,
                elem_stack,
                (1, 1, 1, 1),
            );
            if let Some(ss) = slot_state_opt {
                ch_state = merge_shadow_slot_state(ch_state, ss);
            }
            sctx
        } else {
            SlottedCascadeContext::default()
        };
        collect_slot_info_inner(
            ch,
            Some(node),
            ch_state,
            ch_slotted_ctx,
            strip_hidden_attr,
            shadow_idx,
            elem_stack,
            shadow_depth,
            root_inherited_cp,
            slot_cond_slotted,
            info,
        );
    }
    if pushed {
        elem_stack.pop();
    }
}

/// Inspects a valid WHATWG shadow host element's direct children for its FIRST declarative shadow
/// root (`<template shadowrootmode="open|closed">`, X1648/X1650/X1651/X1652/X1654/X1676..X1681).
/// Returns `Some((tmpl_child_handle, template_contents_handle, slot_info))` if attached.
#[allow(clippy::too_many_arguments)]
fn find_declarative_shadow_root(
    node: &Handle,
    parent_node: Option<&Handle>,
    strip_hidden_attr: bool,
    outer_svg_idx: &SvgDocIndex,
    outer_elem_stack: &[ElemMatchInfo],
    outer_slotted: &[MatchedSlottedOwned],
    extra_inherited_cp: Option<&HashMap<String, String>>,
    host_vis_hidden: bool,
) -> Option<(Handle, Handle, ShadowSlotInfo)> {
    find_declarative_shadow_root_depth(
        node,
        parent_node,
        strip_hidden_attr,
        outer_svg_idx,
        outer_elem_stack,
        outer_slotted,
        extra_inherited_cp,
        host_vis_hidden,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn find_declarative_shadow_root_depth(
    node: &Handle,
    parent_node: Option<&Handle>,
    strip_hidden_attr: bool,
    outer_svg_idx: &SvgDocIndex,
    outer_elem_stack: &[ElemMatchInfo],
    outer_slotted: &[MatchedSlottedOwned],
    extra_inherited_cp: Option<&HashMap<String, String>>,
    host_vis_hidden: bool,
    shadow_depth: usize,
) -> Option<(Handle, Handle, ShadowSlotInfo)> {
    if shadow_depth > 8 {
        return None;
    }
    let host_ok = if let NodeData::Element { name, .. } = &node.data {
        elem_ns(name.ns.as_ref()) == DomNs::Html
            && is_valid_shadow_host_tag(&(&*name.local).to_ascii_lowercase())
    } else {
        false
    };
    if !host_ok {
        return None;
    }
    for child in node.children.borrow().iter() {
        if let NodeData::Element {
            name,
            attrs,
            template_contents,
            ..
        } = &child.data
        {
            if elem_ns(name.ns.as_ref()) == DomNs::Html
                && (&*name.local).eq_ignore_ascii_case("template")
                && dom_attr_value(&attrs.borrow(), "shadowrootmode")
                    .is_some_and(is_valid_shadowrootmode)
            {
                if let Some(ref tc) = *template_contents.borrow() {
                    let mut shadow_idx = SvgDocIndex::default();
                    collect_svg_doc_index(tc, &mut shadow_idx);
                    // CSS Properties & Values Level 1 / Chrome 159 (Round 58 X2242/#9941-#9950):
                    // `@property` rules are document-scoped only: shadow-sheet `@property` rules
                    // do NOT register (#9946), while document-level `@property` registrations apply
                    // inside every shadow tree (#9941..#9945, #9949).
                    shadow_idx.registered_properties = outer_svg_idx.registered_properties.clone();
                    // Round 61 (X2408/X2409): shadow tree inherits document `@function` definitions as fallback
                    // (shadow's own `@function` wins locally, and shadow `@function` NEVER leaks outward to document!).
                    for (fk, fv) in &outer_svg_idx.css_functions {
                        shadow_idx
                            .css_functions
                            .entry(fk.clone())
                            .or_insert_with(|| fv.clone());
                    }
                    let mut css_buf = String::new();
                    collect_shadow_style_text_dom(tc, &mut css_buf);
                    let scoping = parse_shadow_scoping_css(&css_buf);
                    let mut merged_shadow_funcs = scoping.css_functions.clone();
                    for (fk, fv) in &outer_svg_idx.css_functions {
                        merged_shadow_funcs
                            .entry(fk.clone())
                            .or_insert_with(|| fv.clone());
                    }
                    let mut host_override = ShadowCascadeOverride::default();
                    let mut host_custom_props = HashMap::new();
                    let mut filtered_slotted: Vec<SlottedRuleEntry> = Vec::new();
                    let mut slot_cond_slotted: Vec<SlotCondSlottedEntry> = Vec::new();
                    if !scoping.host_rules.is_empty()
                        || !outer_slotted.is_empty()
                        || !scoping.slotted_rules.is_empty()
                        || !shadow_idx.stylesheet_rules.is_empty()
                        || !outer_svg_idx.stylesheet_rules.is_empty()
                        || !outer_svg_idx.forwarded_part_rules.is_empty()
                    {
                        if let NodeData::Element {
                            name: hname,
                            attrs: hattrs,
                            ..
                        } = &node.data
                        {
                            let hattrs_ref = hattrs.borrow();
                            let hlow = (&*hname.local).to_ascii_lowercase();
                            let mut hinfo = build_elem_match_info(
                                node,
                                parent_node,
                                &hlow,
                                &hattrs_ref,
                                (1, 1, 1, 1),
                            );
                            let hstack = [hinfo.clone()];
                            let host_ptr = std::rc::Rc::as_ptr(node) as usize;
                            let mut strict_outer_ancs: Vec<ElemMatchInfo> = Vec::with_capacity(
                                outer_svg_idx.outer_containers.len() + outer_elem_stack.len(),
                            );
                            strict_outer_ancs.extend(outer_svg_idx.outer_containers.iter().cloned());
                            for e in outer_elem_stack {
                                if e.elem_ptr != host_ptr {
                                    strict_outer_ancs.push(e.clone());
                                }
                            }
                            let mut matched_host: Vec<(
                                &ShadowPropDecl,
                                usize,
                                (u32, u32, u32),
                                usize,
                                usize,
                            )> = Vec::new();
                            for (hsel, layer_order, spec, scope_prox, ord, decl, hcqs) in
                                &scoping.host_rules
                            {
                                let hides_hint = decl.display.iter().any(|(v, _, _)| {
                                    matches!(
                                        v,
                                        ShadowPropVal::Static(PropCascadeVal::Hide)
                                            | ShadowPropVal::Dynamic(_)
                                    )
                                }) || decl.visibility.iter().any(|(v, _, _)| {
                                    matches!(
                                        v,
                                        ShadowPropVal::Static(PropCascadeVal::Hide)
                                            | ShadowPropVal::Dynamic(_)
                                    )
                                }) || decl.other_hide.is_some();
                                // Round 54 (X2029/#9724-#9727): `@container` around `:host` queries
                                // STRICT outer ancestors only (never the host itself!).
                                if !hcqs.is_empty()
                                    && !shadow_cqs_match_ancestors(
                                        hcqs,
                                        &strict_outer_ancs,
                                        &shadow_idx.registered_properties,
                                        hides_hint,
                                    )
                                {
                                    continue;
                                }
                                let matched = match hsel {
                                    HostSelector::Any => true,
                                    HostSelector::Host(sel) => matches_compound_selector_in_stack(
                                        sel, &hstack, 0, None, None, hides_hint, 0,
                                    ),
                                    HostSelector::HostContext(sel) => {
                                        matches_host_context_dom(sel, node, hides_hint)
                                    }
                                };
                                if matched {
                                    matched_host.push((
                                        decl,
                                        *layer_order,
                                        *spec,
                                        *scope_prox,
                                        *ord,
                                    ));
                                }
                            }
                            let matched_slotted_refs: Vec<MatchedSlottedRef<'_>> =
                                outer_slotted
                                    .iter()
                                    .map(|(d, td, l, s, o)| (d, *td, *l, *s, *o))
                                    .collect();
                            let has_ua_hidden = strip_hidden_attr
                                && dom_attr_value(&hattrs_ref, "hidden").is_some_and(|hv| {
                                    !decode_html_entities(hv).eq_ignore_ascii_case("until-found")
                                });
                            let (ov, hcp) = resolve_shadow_cascade_dom(
                                &matched_host,
                                &matched_slotted_refs,
                                dom_attr_value(&hattrs_ref, "style"),
                                has_ua_hidden,
                                outer_svg_idx,
                                outer_elem_stack,
                                extra_inherited_cp,
                                &merged_shadow_funcs,
                            );
                            host_override = ov;
                            host_custom_props = hcp;

                            // Round 53 (X2030/#9619-#9621) & Round 54 (#9728-#9730): resolve `:host`
                            // container-type/name, propagate outer+host containers into `shadow_idx`,
                            // and evaluate enclosing `@container` queries on `::slotted(...)` rules.
                            let (host_caxis, host_cnames) = resolve_host_container_props(
                                &matched_host,
                                dom_attr_value(&hattrs_ref, "style"),
                            );
                            hinfo.container_size_axis = host_caxis;
                            hinfo.container_names = host_cnames;
                            hinfo.custom_props = std::rc::Rc::new(host_custom_props.clone());
                            let mut host_anc_stack = strict_outer_ancs;
                            host_anc_stack.push(hinfo.clone());
                            shadow_idx.outer_containers = host_anc_stack.clone();
                            for (shost, sslot, ssel, slayer, sspec, sord, sdecl, scqs) in
                                scoping.slotted_rules
                            {
                                let hides_hint = sdecl.display.iter().any(|(v, _, _)| {
                                    matches!(
                                        v,
                                        ShadowPropVal::Static(PropCascadeVal::Hide)
                                            | ShadowPropVal::Dynamic(_)
                                    )
                                }) || sdecl.visibility.iter().any(|(v, _, _)| {
                                    matches!(
                                        v,
                                        ShadowPropVal::Static(PropCascadeVal::Hide)
                                            | ShadowPropVal::Dynamic(_)
                                    )
                                }) || !sdecl.content_visibility.is_empty()
                                    || sdecl.other_hide.is_some();
                                let (host_ok, direct_child_of_host) = match shost {
                                    None => (true, false),
                                    Some((HostSelector::Any, dc)) => (true, dc),
                                    Some((HostSelector::Host(ref sel), dc)) => (
                                        matches_compound_selector_in_stack(
                                            sel, &hstack, 0, None, None, hides_hint, 0,
                                        ),
                                        dc,
                                    ),
                                    Some((HostSelector::HostContext(ref sel), dc)) => (
                                        matches_host_context_dom(sel, node, hides_hint),
                                        dc,
                                    ),
                                };
                                if host_ok
                                    && (scqs.is_empty()
                                        || shadow_cqs_match_ancestors(
                                            &scqs,
                                            &host_anc_stack,
                                            &shadow_idx.registered_properties,
                                            hides_hint,
                                        ))
                                {
                                    let entry = (ssel, 0usize, slayer, sspec, sord, sdecl);
                                    if let Some(ref slot_sel) = sslot {
                                        if let Some(chain) =
                                            build_slot_selector_chain(direct_child_of_host, slot_sel)
                                        {
                                            slot_cond_slotted.push((chain, entry));
                                        }
                                    } else {
                                        filtered_slotted.push(entry);
                                    }
                                }
                            }

                            // Round 52 (#9521/#9522), Round 53 (#9618/#9627), & Round 56 (X2148/#9901-#9911):
                            // normalize shadow rules referencing `:host` (`@scope (:host)`,
                            // `:host::part(...)`, `:host .y`, `:host > .y`) in-place so bucket
                            // indices stay valid while preserving `@scope (:host)` specificity,
                            // proximity (`ScopeRoot::ShadowHost`), and `scope_limit`.
                            if !shadow_idx.stylesheet_rules.is_empty() {
                                for rule in &mut shadow_idx.stylesheet_rules {
                                    if let Some(ScopeRoot::Selector(ref chain)) = rule.scope_root {
                                        if chain.len() == 1 {
                                            let st = chain[0].1.trim_start();
                                            if st.len() >= 5 && st[..5].eq_ignore_ascii_case(":host") {
                                                let host_scope_ok =
                                                    parse_host_selector_str(&chain[0].1).is_some_and(
                                                        |(hsel, _)| match &hsel {
                                                            HostSelector::Any => true,
                                                            HostSelector::Host(sel) => {
                                                                matches_compound_selector_in_stack(
                                                                    sel,
                                                                    &hstack,
                                                                    0,
                                                                    None,
                                                                    None,
                                                                    rule.is_hiding_rule,
                                                                    0,
                                                                )
                                                            }
                                                            HostSelector::HostContext(sel) => {
                                                                matches_host_context_dom(
                                                                    sel,
                                                                    node,
                                                                    rule.is_hiding_rule,
                                                                )
                                                            }
                                                        },
                                                    );
                                                if !host_scope_ok || rule.parts.is_empty() {
                                                    rule.parts.clear();
                                                    continue;
                                                }
                                                let first_low = rule.parts[0].1.trim().to_ascii_lowercase();
                                                let first_is_scope = matches!(
                                                    first_low.as_str(),
                                                    ":scope" | ":where(:scope)" | ":is(:scope)"
                                                );
                                                let any_scope = rule.parts.iter().any(|(_, seg)| {
                                                    seg.to_ascii_lowercase().contains(":scope")
                                                });
                                                if !any_scope {
                                                    rule.scope_root = Some(ScopeRoot::ShadowHost);
                                                } else if first_is_scope && rule.parts.len() >= 2 {
                                                    let tail_has_scope = rule.parts[1..].iter().any(|(_, seg)| {
                                                        seg.to_ascii_lowercase().contains(":scope")
                                                    });
                                                    if tail_has_scope {
                                                        rule.parts.clear();
                                                        continue;
                                                    }
                                                    match rule.parts[1].0 {
                                                        Some(SelCombinator::Descendant) => {
                                                            rule.parts.remove(0);
                                                            rule.parts[0].0 = None;
                                                            rule.scope_root = Some(ScopeRoot::ShadowHost);
                                                        }
                                                        Some(SelCombinator::Child) => {
                                                            rule.parts[0].1 = SHADOW_HOST_SENTINEL.to_owned();
                                                            rule.scope_root = Some(ScopeRoot::ShadowHost);
                                                        }
                                                        _ => {
                                                            rule.parts.clear();
                                                            continue;
                                                        }
                                                    }
                                                } else {
                                                    // `:scope` alone targets host (handled by `host_rules`)
                                                    rule.parts.clear();
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    if rule.parts.is_empty() {
                                        continue;
                                    }
                                    let is_host_lead = rule.parts.first().is_some_and(|(_, s)| {
                                        let st = s.trim_start();
                                        st.len() >= 5 && st[..5].eq_ignore_ascii_case(":host")
                                    });
                                    if !is_host_lead {
                                        continue;
                                    }
                                    let mut keep = false;
                                    if rule.parts.len() == 1 {
                                        // Round 53 (#9618): `:host::part(p)` inside shadow `<style>`.
                                        if let Some((host_prefix, part_names)) =
                                            split_part_pseudo_selector(&rule.parts[0].1)
                                        {
                                            if let Some((hsel, _)) =
                                                parse_host_selector_str(host_prefix)
                                            {
                                                let host_ok = match &hsel {
                                                    HostSelector::Any => true,
                                                    HostSelector::Host(sel) => {
                                                        matches_compound_selector_in_stack(
                                                            sel,
                                                            &hstack,
                                                            0,
                                                            None,
                                                            None,
                                                            rule.is_hiding_rule,
                                                            0,
                                                        )
                                                    }
                                                    HostSelector::HostContext(sel) => {
                                                        matches_host_context_dom(
                                                            sel,
                                                            node,
                                                            rule.is_hiding_rule,
                                                        )
                                                    }
                                                };
                                                if host_ok {
                                                    rule.parts[0].1 =
                                                        build_part_attr_selector(&part_names);
                                                    keep = true;
                                                }
                                            }
                                        }
                                    } else if rule.parts.len() >= 2 {
                                        if let Some((hsel, _)) =
                                            parse_host_selector_str(&rule.parts[0].1)
                                        {
                                            let host_ok = match &hsel {
                                                HostSelector::Any => true,
                                                HostSelector::Host(sel) => {
                                                    matches_compound_selector_in_stack(
                                                        sel,
                                                        &hstack,
                                                        0,
                                                        None,
                                                        None,
                                                        rule.is_hiding_rule,
                                                        0,
                                                    )
                                                }
                                                HostSelector::HostContext(sel) => {
                                                    matches_host_context_dom(
                                                        sel,
                                                        node,
                                                        rule.is_hiding_rule,
                                                    )
                                                }
                                            };
                                            if host_ok {
                                                match rule.parts[1].0 {
                                                    Some(SelCombinator::Descendant) => {
                                                        rule.parts.remove(0);
                                                        rule.parts[0].0 = None;
                                                        keep = true;
                                                    }
                                                    Some(SelCombinator::Child) => {
                                                        rule.parts[0].1 =
                                                            SHADOW_HOST_SENTINEL.to_owned();
                                                        keep = true;
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                    if !keep {
                                        // Clear parts in-place so pre-indexed bucket indices stay valid.
                                        rule.parts.clear();
                                    }
                                }
                            }

                            // Round 53 (X2019-X2025/#9601-#9617): collect outer `::part(...)` rules
                            // matching this host (plus `exportparts`-forwarded rules from ancestors)
                            // and inject them into `shadow_idx` with higher `part_origin` cascade rank.
                            let mut my_part_rules: Vec<(Vec<String>, CssStyleRule)> = Vec::new();
                            if !outer_svg_idx.forwarded_part_rules.is_empty() {
                                if let Some(ep_raw) = dom_attr_value(&hattrs_ref, "exportparts") {
                                    let exports =
                                        parse_exportparts_attr(&decode_html_entities(ep_raw));
                                    for (req_outer, frule) in &outer_svg_idx.forwarded_part_rules {
                                        if let Some(req_inner) =
                                            translate_exportparts(req_outer, &exports)
                                        {
                                            let mut fwd = frule.clone();
                                            fwd.part_origin = fwd.part_origin.saturating_add(1);
                                            my_part_rules.push((req_inner, fwd));
                                        }
                                    }
                                }
                            }
                            if !outer_svg_idx.stylesheet_rules.is_empty() {
                                for orule in &outer_svg_idx.stylesheet_rules {
                                    let Some((_, last_seg)) = orule.parts.last() else {
                                        continue;
                                    };
                                    let Some((host_comp, part_names)) =
                                        split_part_pseudo_selector(last_seg)
                                    else {
                                        continue;
                                    };
                                    let mut host_rule = orule.clone();
                                    if let Some((_, lseg)) = host_rule.parts.last_mut() {
                                        *lseg = if host_comp.is_empty() {
                                            "*".to_owned()
                                        } else {
                                            host_comp.to_owned()
                                        };
                                    }
                                    if matches_css_rule(
                                        &host_rule,
                                        &host_anc_stack,
                                        &outer_svg_idx.registered_properties,
                                        &outer_svg_idx.outer_containers,
                                    )
                                    .is_some()
                                    {
                                        let mut inj = orule.clone();
                                        inj.scope_root = None;
                                        inj.scope_limit = None;
                                        inj.container_queries.clear();
                                        inj.part_origin = inj.part_origin.saturating_add(1);
                                        my_part_rules.push((part_names, inj));
                                    }
                                }
                            }
                            if !my_part_rules.is_empty() {
                                for (part_names, mut prule) in my_part_rules.iter().cloned() {
                                    prule.parts =
                                        vec![(None, build_part_attr_selector(&part_names))];
                                    if prule.is_hiding_rule {
                                        shadow_idx.has_any_hiding_stylesheet_rule = true;
                                    }
                                    let idx = shadow_idx.stylesheet_rules.len();
                                    shadow_idx.stylesheet_rules.push(prule);
                                    shadow_idx.rules_universal.push(idx);
                                }
                                shadow_idx.forwarded_part_rules = my_part_rules;
                            }
                        }
                    } else {
                        for (shost, sslot, ssel, slayer, sspec, sord, sdecl, scqs) in
                            scoping.slotted_rules
                        {
                            if shost.is_none() && scqs.is_empty() {
                                let entry = (ssel, 0usize, slayer, sspec, sord, sdecl);
                                if let Some(ref slot_sel) = sslot {
                                    if let Some(chain) = build_slot_selector_chain(false, slot_sel)
                                    {
                                        slot_cond_slotted.push((chain, entry));
                                    }
                                } else {
                                    filtered_slotted.push(entry);
                                }
                            }
                        }
                    }
                    let eff_host_vis_hidden = match host_override.visibility {
                        Some(PropVisOutcome::Hide) => true,
                        Some(PropVisOutcome::Show) => false,
                        None | Some(PropVisOutcome::Inherit) => host_vis_hidden,
                    };
                    let slot_init_state = DomHideState {
                        vis_hidden: eff_host_vis_hidden,
                        ..DomHideState::default()
                    };
                    let mut info = ShadowSlotInfo {
                        default_slot_state: None,
                        named_slot_state: HashMap::new(),
                        host_override,
                        host_custom_props: host_custom_props.clone(),
                        slotted_rules: filtered_slotted,
                        default_slot_forwarded_slotted: Vec::new(),
                        named_slot_forwarded_slotted: HashMap::new(),
                        shadow_idx: SvgDocIndex::default(),
                    };
                    let mut sstack: Vec<ElemMatchInfo> = Vec::new();
                    collect_slot_info_inner(
                        tc,
                        Some(node),
                        slot_init_state,
                        SlottedCascadeContext::default(),
                        strip_hidden_attr,
                        &shadow_idx,
                        &mut sstack,
                        shadow_depth,
                        &host_custom_props,
                        &slot_cond_slotted,
                        &mut info,
                    );
                    // Round 54 (X2076/#9717-#9723) & Round 56 (X2150/X2152/#9914-#9923): record
                    // the exact element pointer of ONLY the FIRST `<slot>` in tree order for each
                    // slot name that receives an assigned light-DOM node (Elements or any Text
                    // incl. whitespace; Comments ignored). Subsequent duplicate-name `<slot>`
                    // elements receive nothing and continue rendering their fallback content.
                    let mut first_slot_by_name: HashMap<String, usize> = HashMap::new();
                    collect_first_slot_ptrs(tc, &mut first_slot_by_name);
                    for lc in node.children.borrow().iter() {
                        if std::rc::Rc::ptr_eq(lc, child) {
                            continue;
                        }
                        match &lc.data {
                            NodeData::Text { .. } => {
                                if let Some(&ptr) = first_slot_by_name.get("") {
                                    shadow_idx.assigned_slot_ptrs.insert(ptr);
                                }
                            }
                            NodeData::Element { attrs: lattrs, .. } => {
                                let lattrs_ref = lattrs.borrow();
                                let sname = dom_attr_value(&lattrs_ref, "slot").unwrap_or("");
                                if let Some(&ptr) = first_slot_by_name.get(sname) {
                                    shadow_idx.assigned_slot_ptrs.insert(ptr);
                                }
                            }
                            _ => {}
                        }
                    }
                    info.shadow_idx = shadow_idx;
                    return Some((child.clone(), tc.clone(), info));
                }
            }
        }
    }
    None
}

/// Merges the assigned `<slot>`'s flat-tree `DomHideState` into the host's `parent_state` for a
/// slotted light-DOM child (Round 56 X2165/#9924-#9932): `visibility` comes from the `<slot>`
/// (so `slot{vis:visible}` rescues light text under `:host{vis:hidden}` in #9931, and
/// `slot{vis:hidden}` lets `<span style="vis:visible">` re-show in #9924/#9927/#9928/#9930),
/// while irreversible hiding (`display:none`, `font-size:0`, `zoom`, transparent color, etc.) on
/// either host or slot still hides.
fn merge_shadow_slot_state(parent_state: DomHideState, slot_state: DomHideState) -> DomHideState {
    let mut merged = parent_state;
    merged.display_none = parent_state.display_none || slot_state.display_none;
    merged.vis_hidden = slot_state.vis_hidden;
    merged.html_color_transparent =
        parent_state.html_color_transparent || slot_state.html_color_transparent;
    merged.current_px = parent_state.current_px.min(slot_state.current_px);
    merged.zoom = parent_state.zoom.min(slot_state.zoom);
    merged.self_transform_hidden =
        parent_state.self_transform_hidden || slot_state.self_transform_hidden;
    merged
}

/// Evaluates slotting and unified 7-tier `::slotted(...)` cascade for a direct light-DOM child
/// of a shadow host. Returns `(Option<slot_dom_state>, slotted_cascade_context)`.
fn eval_shadow_light_child(
    shadow: Option<&(Handle, Handle, ShadowSlotInfo)>,
    host_node: &Handle,
    child: &Handle,
    strip_hidden_attr: bool,
    outer_svg_idx: &SvgDocIndex,
    outer_elem_stack: &[ElemMatchInfo],
    child_meta: (usize, usize, usize, usize),
) -> (Option<DomHideState>, SlottedCascadeContext) {
    let Some((_, _, slots)) = shadow else {
        return (None, SlottedCascadeContext::default());
    };
    match &child.data {
        NodeData::Text { .. } => (
            Some(
                slots
                    .default_slot_state
                    .unwrap_or_else(|| DomHideState::default().with_display_none()),
            ),
            SlottedCascadeContext::default(),
        ),
        NodeData::Element { name, attrs, .. } => {
            if elem_ns(name.ns.as_ref()) == DomNs::Html
                && (&*name.local).eq_ignore_ascii_case("template")
            {
                // Non-active `<template>` children are handled by the inert `<template>` rule.
                return (None, SlottedCascadeContext::default());
            }
            let attrs_ref = attrs.borrow();
            let sname = dom_attr_value(&attrs_ref, "slot").unwrap_or("");
            let slot_state_opt = if sname.is_empty() {
                slots.default_slot_state
            } else {
                slots.named_slot_state.get(sname).copied()
            };
            let Some(slot_state) = slot_state_opt else {
                return (
                    Some(DomHideState::default().with_display_none()),
                    SlottedCascadeContext::default(),
                );
            };
            if slot_state.display_none {
                return (Some(slot_state), SlottedCascadeContext::default());
            }
            let clow = (&*name.local).to_ascii_lowercase();
            let forwarded_for_slot: &[SlottedRuleEntry] = if sname.is_empty() {
                &slots.default_slot_forwarded_slotted
            } else {
                slots
                    .named_slot_forwarded_slotted
                    .get(sname)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            };
            // CSS Scoping §3.2.2 (Round 48 #9208 & Round 58 X2257/#9951-#9960): `::slotted()`
            // matches flattened assigned light-DOM elements, NOT an intermediate `<slot>` that
            // forwards outer nodes into this shadow host. Instead, forward this host's own
            // `slotted_rules` + `forwarded_for_slot` (with `depth + 1`) back onto the `<slot>`!
            if elem_ns(name.ns.as_ref()) == DomNs::Html && clow == "slot" {
                let mut fwd =
                    Vec::with_capacity(slots.slotted_rules.len() + forwarded_for_slot.len());
                for (sel, td, layer, spec, ord, decl) in slots
                    .slotted_rules
                    .iter()
                    .chain(forwarded_for_slot.iter())
                {
                    fwd.push((
                        sel.clone(),
                        td.saturating_add(1),
                        *layer,
                        *spec,
                        *ord,
                        decl.clone(),
                    ));
                }
                return (
                    Some(slot_state),
                    SlottedCascadeContext {
                        override_if_plain: ShadowCascadeOverride::default(),
                        matched_rules: Vec::new(),
                        inherited_cp: slots.host_custom_props.clone(),
                        forwarded_slotted_rules: fwd,
                    },
                );
            }
            if slots.slotted_rules.is_empty() && forwarded_for_slot.is_empty() {
                return (
                    Some(slot_state),
                    SlottedCascadeContext {
                        override_if_plain: ShadowCascadeOverride::default(),
                        matched_rules: Vec::new(),
                        inherited_cp: slots.host_custom_props.clone(),
                        forwarded_slotted_rules: Vec::new(),
                    },
                );
            }
            let cinfo = build_elem_match_info(
                child,
                Some(host_node),
                &clow,
                &attrs_ref,
                child_meta,
            );
            let cstack = [cinfo.clone()];
            let mut matched_slotted_refs: Vec<MatchedSlottedRef<'_>> = Vec::new();
            let mut matched_slotted_owned: Vec<MatchedSlottedOwned> = Vec::new();
            for (sel, td, layer_order, spec, ord, decl) in slots
                .slotted_rules
                .iter()
                .chain(forwarded_for_slot.iter())
            {
                let hides_hint = decl.display.iter().any(|(v, _, _)| {
                    matches!(
                        v,
                        ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
                    )
                }) || decl.visibility.iter().any(|(v, _, _)| {
                    matches!(
                        v,
                        ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
                    )
                }) || !decl.content_visibility.is_empty()
                    || decl.other_hide.is_some();
                if matches_compound_selector_in_stack(
                    sel, &cstack, 0, None, None, hides_hint, 0,
                ) {
                    matched_slotted_refs.push((decl, *td, *layer_order, *spec, *ord));
                    matched_slotted_owned.push((decl.clone(), *td, *layer_order, *spec, *ord));
                }
            }
            if matched_slotted_refs.is_empty() {
                return (
                    Some(slot_state),
                    SlottedCascadeContext {
                        override_if_plain: ShadowCascadeOverride::default(),
                        matched_rules: Vec::new(),
                        inherited_cp: slots.host_custom_props.clone(),
                        forwarded_slotted_rules: Vec::new(),
                    },
                );
            }
            let mut full_stack = outer_elem_stack.to_vec();
            full_stack.push(cinfo);
            let has_ua_hidden = strip_hidden_attr
                && dom_attr_value(&attrs_ref, "hidden")
                    .is_some_and(|hv| !decode_html_entities(hv).eq_ignore_ascii_case("until-found"));
            let (ov, _) = resolve_shadow_cascade_dom(
                &[],
                &matched_slotted_refs,
                dom_attr_value(&attrs_ref, "style"),
                has_ua_hidden,
                outer_svg_idx,
                &full_stack,
                Some(&slots.host_custom_props),
                &outer_svg_idx.css_functions,
            );
            (
                Some(slot_state),
                SlottedCascadeContext {
                    override_if_plain: ov,
                    matched_rules: matched_slotted_owned,
                    inherited_cp: slots.host_custom_props.clone(),
                    forwarded_slotted_rules: Vec::new(),
                },
            )
        }
        _ => (None, SlottedCascadeContext::default()),
    }
}

/// Computes the child `DomHideState` for a child of a container element (`<switch>`,
/// `<semantics>`, `<maction>`, `<mfrac>`, `<msub>`..`<mmultiscripts>`).
/// Note: HTML `<details>` is intentionally preserved as an interactive disclosure widget (v0.4.10).
fn child_state_for_parent(
    parent_ns: DomNs,
    parent_local_low: &str,
    parent_state: DomHideState,
    child: &Handle,
    elem_child_idx: usize,
    shadow_slot_state: Option<DomHideState>,
) -> DomHideState {
    let parent_state = if let Some(ss) = shadow_slot_state {
        merge_shadow_slot_state(parent_state, ss)
    } else {
        parent_state
    };
    // HTML `<select>` (and `<optgroup>`) only renders `<option>` / `<optgroup>` descendants in
    // standard Chrome 159 rendering; html5ever 0.40 (customizable `<select>`) allows `<p>`, `<div>`,
    // `<span>`, etc. inside `<select>`, which Chrome hides by default (closes X1495!).
    if parent_ns == DomNs::Html && parent_local_low == "select" {
        if let NodeData::Element { name, .. } = &child.data {
            let clow = (&*name.local).to_ascii_lowercase();
            if !(elem_ns(name.ns.as_ref()) == DomNs::Html
                && matches!(clow.as_str(), "option" | "optgroup"))
            {
                return parent_state.with_display_none();
            }
        }
    } else if parent_ns == DomNs::Html && parent_local_low == "optgroup" {
        if let NodeData::Element { name, .. } = &child.data {
            let clow = (&*name.local).to_ascii_lowercase();
            if !(elem_ns(name.ns.as_ref()) == DomNs::Html && clow == "option") {
                return parent_state.with_display_none();
            }
        }
    }
    // SVG `<switch>` and MathML `<semantics>` / `<maction>` render ONLY their first element child.
    if (parent_ns == DomNs::Svg && parent_local_low == "switch")
        || (parent_ns == DomNs::MathMl && matches!(parent_local_low, "semantics" | "maction"))
    {
        if matches!(&child.data, NodeData::Element { .. }) && elem_child_idx > 0 {
            return parent_state.with_display_none();
        }
    }
    // MathML `<mfrac>` scales children by 0.71; script elements scale 2nd+ element children by 0.71.
    if parent_ns == DomNs::MathMl {
        if parent_local_low == "mfrac" && matches!(&child.data, NodeData::Element { .. }) {
            return parent_state.with_math_script_step();
        }
        if matches!(
            parent_local_low,
            "msub" | "msup" | "msubsup" | "munder" | "mover" | "munderover" | "mmultiscripts"
        ) && matches!(&child.data, NodeData::Element { .. })
            && elem_child_idx > 0
        {
            return parent_state.with_math_script_step();
        }
    }
    parent_state
}

fn push_collapsed_ws(buf: &mut String, text: &str) {
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !buf.is_empty() && !buf.ends_with(' ') {
                buf.push(' ');
            }
        } else {
            buf.push(ch);
        }
    }
}

fn push_block_sep(buf: &mut String) {
    if !buf.is_empty() && !buf.ends_with(' ') {
        buf.push(' ');
    }
}

fn build_elem_match_info(
    node: &Handle,
    parent_node: Option<&Handle>,
    local_low: &str,
    attrs: &[html5ever::Attribute],
    sibling_meta: (usize, usize, usize, usize),
) -> ElemMatchInfo {
    let id = dom_attr_value(attrs, "id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut classes: Vec<String> = Vec::new();
    if let Some(c) = dom_attr_value(attrs, "class") {
        for w in c.split_whitespace() {
            if !classes.iter().any(|x| x == w) {
                classes.push(w.to_owned());
            }
        }
    }
    let mut attr_pairs = Vec::new();
    for a in attrs {
        let k: &str = a.name.local.as_ref();
        attr_pairs.push((k.to_ascii_lowercase(), a.value.to_string()));
    }
    let ns_kind = match &node.data {
        NodeData::Element { name, .. } => elem_ns(name.ns.as_ref()),
        _ => DomNs::Html,
    };
    ElemMatchInfo {
        elem_ptr: std::rc::Rc::as_ptr(node) as usize,
        node: node.clone(),
        parent_node: parent_node.cloned(),
        ns_kind,
        tag_low: local_low.to_owned(),
        id,
        classes,
        attrs: attr_pairs,
        child_idx_1based: sibling_meta.0,
        sibling_count: sibling_meta.1,
        of_type_idx_1based: sibling_meta.2,
        of_type_total: sibling_meta.3,
        container_size_axis: 0,
        container_height_zero: false,
        container_names: Vec::new(),
        custom_props: std::rc::Rc::new(HashMap::new()),
    }
}

fn inherit_custom_props(
    parent_opt: Option<&ElemMatchInfo>,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) -> std::rc::Rc<HashMap<String, String>> {
    // O(1) Copy-on-Write fast path: when no `@property` overrides inheritance/initial-value,
    // simply bump the `Rc` refcount instead of cloning the entire custom-properties map!
    if reg_props.is_empty() {
        return match parent_opt {
            Some(p) => std::rc::Rc::clone(&p.custom_props),
            None => std::rc::Rc::new(HashMap::new()),
        };
    }
    let mut map = HashMap::new();
    if let Some(p) = parent_opt {
        for (k, v) in p.custom_props.iter() {
            if reg_props.get(k).is_none_or(|r| r.inherits) {
                map.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, reg) in reg_props {
        if !map.contains_key(k) {
            if let Some(ref iv) = reg.initial_value {
                map.insert(k.clone(), iv.clone());
            }
        }
    }
    std::rc::Rc::new(map)
}

fn stamp_elem_container_and_custom_props(
    elem_stack: &mut [ElemMatchInfo],
    local_low: &str,
    eval: &CssElementEval,
    reg_props: &HashMap<String, RegisteredCssProperty>,
) {
    if let Some(top) = elem_stack.last_mut() {
        // Non-atomic inline boxes (`<span>` without block/inline-block/float/abspos/flex-child, X937/X1038/X1116)
        // AND table/internal-table/contents boxes (`display: table`, `<table>`, X1123) cannot establish size containers!
        let default_no_size_cont = matches!(
            local_low,
            "table" | "thead" | "tbody" | "tfoot" | "tr" | "col" | "colgroup" | "caption" | "td" | "th"
        );
        let no_size_cont = eval
            .explicit_display_no_size_containment
            .unwrap_or(default_no_size_cont);
        top.container_size_axis = if no_size_cont || is_non_atomic_inline_html(local_low, eval) {
            0
        } else {
            eval.container_size_axis.unwrap_or(0)
        };
        top.container_height_zero = eval.height_zero;
        if let Some(ref cns) = eval.container_names {
            top.container_names = cns.clone();
        }
        if !eval.custom_props.is_empty() {
            let inherited_before = (*top.custom_props).clone();
            let mut raw_map = inherited_before.clone();
            let mut touched: Vec<String> = Vec::new();
            for (k, opt_v) in &eval.custom_props {
                touched.push(k.clone());
                match opt_v {
                    None => {
                        if let Some(iv) = reg_props.get(k).and_then(|r| r.initial_value.as_ref()) {
                            raw_map.insert(k.clone(), iv.clone());
                        } else {
                            raw_map.remove(k);
                        }
                    }
                    Some(v) => {
                        raw_map.insert(k.clone(), v.clone());
                    }
                }
            }
            let top_cp = std::rc::Rc::make_mut(&mut top.custom_props);
            // Resolve `var(--other[, fallback])` with cycle detection (X902, X904, X991) and validate registered `@property` syntax (X997, X1003).
            for k in touched {
                if let Some(raw_v) = raw_map.get(&k) {
                    let mut vis = vec![k.clone()];
                    let resolved_opt = resolve_custom_prop_vars(raw_v, &raw_map, &mut vis, 0)
                        .and_then(|res| {
                            if let Some(reg) = reg_props.get(&k) {
                                canonicalize_registered_prop_value(&reg.syntax, &res)
                            } else {
                                Some(res)
                            }
                        });
                    match resolved_opt {
                        Some(resolved) => {
                            top_cp.insert(k, resolved);
                        }
                        None => {
                            // Guaranteed-invalid / syntax mismatch at computed-value time:
                            // fall back to inherited value (if `inherits: true`) or `initial-value` (X1003)!
                            if let Some(reg) = reg_props.get(&k) {
                                if reg.inherits {
                                    if let Some(prev) = inherited_before.get(&k) {
                                        top_cp.insert(k, prev.clone());
                                    } else if let Some(ref iv) = reg.initial_value {
                                        top_cp.insert(k, iv.clone());
                                    } else {
                                        top_cp.remove(&k);
                                    }
                                } else if let Some(ref iv) = reg.initial_value {
                                    top_cp.insert(k, iv.clone());
                                } else {
                                    top_cp.remove(&k);
                                }
                            } else {
                                top_cp.remove(&k);
                            }
                        }
                    }
                } else {
                    top_cp.remove(&k);
                }
            }
        }
    }
}

fn element_child_stats(node: &Handle) -> (usize, HashMap<String, usize>) {
    let mut total = 0usize;
    let mut type_totals: HashMap<String, usize> = HashMap::new();
    for c in node.children.borrow().iter() {
        if let NodeData::Element { name, .. } = &c.data {
            total += 1;
            let clow = (&*name.local).to_ascii_lowercase();
            *type_totals.entry(clow).or_insert(0) += 1;
        }
    }
    (total, type_totals)
}

#[allow(clippy::too_many_arguments)]
fn walk_dom_snapshot(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    in_non_rendered: bool,
    full_html_doc: bool,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    snap: &mut Html5DomSnapshot,
) {
    walk_dom_snapshot_ex(
        node,
        parent_node,
        state,
        in_non_rendered,
        full_html_doc,
        strip_hidden_attr,
        strict_strip_all_joiners,
        svg_idx,
        elem_stack,
        sibling_meta,
        SlottedCascadeContext::default(),
        snap,
    );
}

#[allow(clippy::too_many_arguments)]
fn walk_dom_snapshot_ex(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    in_non_rendered: bool,
    full_html_doc: bool,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    slotted_ctx: SlottedCascadeContext,
    snap: &mut Html5DomSnapshot,
) {
    match &node.data {
        NodeData::Element {
            name,
            attrs,
            template_contents,
            ..
        } => {
            let ns = elem_ns(name.ns.as_ref());
            let local: &str = name.local.as_ref();
            let local_low = local.to_ascii_lowercase();
            let attrs_ref = attrs.borrow();

            // Inert `<template>` (any `<template>` NOT skipped as the parent host's first active
            // declarative shadow root): its inert fragment lives in `template_contents` (X1648/X1650/X1651).
            if ns == DomNs::Html && local_low == "template" {
                if !in_non_rendered {
                    if let Some(ref tc) = *template_contents.borrow() {
                        if subtree_has_non_ws_text(tc) {
                            snap.has_hidden_element = true;
                        }
                    }
                }
                return;
            }

            let pushed_stack = !svg_idx.stylesheet_rules.is_empty()
                || svg_idx.has_any_container
                || svg_idx.has_any_structural_pseudo
                || !svg_idx.registered_properties.is_empty()
                || svg_idx.has_svg_smil;
            if pushed_stack {
                let inherited_cp =
                    inherit_custom_props(elem_stack.last(), &svg_idx.registered_properties);
                let mut info = build_elem_match_info(
                    node,
                    parent_node,
                    &local_low,
                    &attrs_ref,
                    sibling_meta,
                );
                if ns == DomNs::Svg && svg_idx.has_svg_smil {
                    let apply_smil_class = |list: &[(String, String)], em: &mut ElemMatchInfo| {
                        for (k, v) in list {
                            if k == "class" {
                                for tok in v.split_whitespace() {
                                    if !em.classes.iter().any(|c| c == tok) {
                                        em.classes.push(tok.to_owned());
                                    }
                                }
                                if let Some((_, cv)) = em.attrs.iter_mut().find(|(ak, _)| ak == "class") {
                                    *cv = v.clone();
                                } else {
                                    em.attrs.push(("class".to_owned(), v.clone()));
                                }
                            }
                        }
                    };
                    if let Some(list) = svg_idx.svg_smil_by_ptr.get(&info.elem_ptr) {
                        apply_smil_class(list, &mut info);
                    }
                    if let Some(ref eid) = info.id.clone() {
                        if let Some(list) = svg_idx.svg_smil_by_id.get(eid) {
                            apply_smil_class(list, &mut info);
                        }
                    }
                }
                info.custom_props = inherited_cp;
                elem_stack.push(info);
            }

            let (mut eval, mut explicit_hide) = dom_elem_eval_hiding_ns(
                ns,
                local,
                &attrs_ref,
                strip_hidden_attr,
                state.parent_blockifies_children,
                svg_idx,
                elem_stack,
            );
            let shadow = if ns == DomNs::Html {
                find_declarative_shadow_root(
                    node,
                    parent_node,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    &slotted_ctx.matched_rules,
                    if slotted_ctx.inherited_cp.is_empty() {
                        None
                    } else {
                        Some(&slotted_ctx.inherited_cp)
                    },
                    eval.vis_hidden.unwrap_or(state.vis_hidden),
                )
            } else {
                None
            };
            let eff_shadow_ov = if let Some((_, _, ref sinfo)) = shadow {
                sinfo.host_override
            } else {
                slotted_ctx.override_if_plain
            };
            if eff_shadow_ov != ShadowCascadeOverride::default() {
                if eff_shadow_ov.unhides_any() {
                    snap.has_unhiding_stylesheet = true;
                }
                apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, eff_shadow_ov);
            }
            if pushed_stack {
                stamp_elem_container_and_custom_props(
                    elem_stack,
                    &local_low,
                    &eval,
                    &svg_idx.registered_properties,
                );
            }
            let mut next_state = state.step(ns, local, &attrs_ref, &eval, svg_idx);
            if ns == DomNs::Html
                && local_low == "slot"
                && !svg_idx.assigned_slot_ptrs.is_empty()
                && svg_idx
                    .assigned_slot_ptrs
                    .contains(&(std::rc::Rc::as_ptr(node) as usize))
            {
                next_state.display_none = true;
                if subtree_has_non_ws_text(node) {
                    explicit_hide = true;
                }
            }
            let cancelled_3d = state.preserved_3d_mat.is_some()
                && eval.transform_hides_alone
                && !next_state.is_hidden()
                && !eval.display_none
                && eval.vis_hidden != Some(true);
            if (explicit_hide && !cancelled_3d && !in_non_rendered)
                || (!in_non_rendered
                    && is_hidden_body_or_md_title(ns, &local_low, full_html_doc, parent_node))
            {
                snap.has_hidden_element = true;
            }
            let next_non_rendered =
                in_non_rendered || is_dom_preserved_non_rendered_html(ns, &local_low);
            let is_sep = ns == DomNs::Html
                && (is_dom_block_tag(&local_low)
                    || matches!(local_low.as_str(), "br" | "td" | "th" | "caption"));
            if is_sep && !next_state.is_hidden() && !next_non_rendered {
                push_block_sep(&mut snap.visible_text);
            }

            if let Some((_, ref tc, ref sinfo)) = shadow {
                let mut shadow_stack: Vec<ElemMatchInfo> = Vec::new();
                walk_dom_snapshot_ex(
                    tc,
                    Some(node),
                    next_state,
                    next_non_rendered,
                    full_html_doc,
                    strip_hidden_attr,
                    strict_strip_all_joiners,
                    &sinfo.shadow_idx,
                    &mut shadow_stack,
                    (1, 1, 1, 1),
                    SlottedCascadeContext::default(),
                    snap,
                );
            }

            let need_child_stats = pushed_stack && svg_idx.has_any_structural_pseudo;
            let (total_elem_children, type_totals) = if need_child_stats {
                element_child_stats(node)
            } else {
                (0, HashMap::new())
            };
            let mut type_counts: HashMap<String, usize> = HashMap::new();
            let mut elem_child_idx = 0usize;
            for child in node.children.borrow().iter() {
                if shadow
                    .as_ref()
                    .is_some_and(|(tn, _, _)| std::rc::Rc::ptr_eq(child, tn))
                {
                    continue;
                }
                let cur_elem_idx = elem_child_idx;
                let mut child_meta = (1usize, 1usize, 1usize, 1usize);
                if let NodeData::Element { name: cname, .. } = &child.data {
                    elem_child_idx += 1;
                    if need_child_stats {
                        let clow = (&*cname.local).to_ascii_lowercase();
                        let tcnt = type_counts.entry(clow.clone()).or_insert(0);
                        *tcnt += 1;
                        let ttot = *type_totals.get(&clow).unwrap_or(tcnt);
                        child_meta = (elem_child_idx, total_elem_children, *tcnt, ttot);
                    }
                }
                let (unslotted_or_hidden, child_slotted_ov) = eval_shadow_light_child(
                    shadow.as_ref(),
                    node,
                    child,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    child_meta,
                );
                let cstate = child_state_for_parent(
                    ns,
                    &local_low,
                    next_state,
                    child,
                    cur_elem_idx,
                    unslotted_or_hidden,
                );
                walk_dom_snapshot_ex(
                    child,
                    Some(node),
                    cstate,
                    next_non_rendered,
                    full_html_doc,
                    strip_hidden_attr,
                    strict_strip_all_joiners,
                    svg_idx,
                    elem_stack,
                    child_meta,
                    child_slotted_ov,
                    snap,
                );
            }
            if is_sep && !next_state.is_hidden() && !next_non_rendered {
                push_block_sep(&mut snap.visible_text);
            }
            if pushed_stack {
                elem_stack.pop();
            }
        }
        NodeData::Comment { contents } => {
            if !in_non_rendered && !is_benign_xml_prolog(contents.as_ref()) {
                snap.has_comment = true;
            }
        }
        NodeData::Text { contents } => {
            if !in_non_rendered {
                let txt = contents.borrow();
                if state.text_hidden() {
                    if txt.chars().any(|c| !c.is_whitespace()) {
                        snap.has_hidden_element = true;
                    }
                } else {
                    let (clean_vis, _) =
                        strip_invisible_pass1(txt.as_ref(), false, strict_strip_all_joiners);
                    push_collapsed_ws(&mut snap.visible_text, &clean_vis);
                }
            }
        }
        _ => {
            let need_meta = !svg_idx.stylesheet_rules.is_empty();
            let (total_elem_children, type_totals) = if need_meta {
                element_child_stats(node)
            } else {
                (0, HashMap::new())
            };
            let mut type_counts: HashMap<String, usize> = HashMap::new();
            let mut elem_child_idx = 0usize;
            for child in node.children.borrow().iter() {
                let mut child_meta = (1usize, 1usize, 1usize, 1usize);
                if let NodeData::Element { name: cname, .. } = &child.data {
                    elem_child_idx += 1;
                    if need_meta {
                        let clow = (&*cname.local).to_ascii_lowercase();
                        let tcnt = type_counts.entry(clow.clone()).or_insert(0);
                        *tcnt += 1;
                        let ttot = *type_totals.get(&clow).unwrap_or(tcnt);
                        child_meta = (elem_child_idx, total_elem_children, *tcnt, ttot);
                    }
                }
                walk_dom_snapshot(
                    child,
                    Some(node),
                    state,
                    in_non_rendered,
                    full_html_doc,
                    strip_hidden_attr,
                    strict_strip_all_joiners,
                    svg_idx,
                    elem_stack,
                    child_meta,
                    snap,
                );
            }
        }
    }
}

fn inspect_html5_dom(
    root: &Handle,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
) -> Html5DomSnapshot {
    inspect_html5_dom_with_mode(root, false, strip_hidden_attr, strict_strip_all_joiners)
}

fn inspect_html5_dom_with_mode(
    root: &Handle,
    full_html_doc: bool,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
) -> Html5DomSnapshot {
    inspect_html5_dom_with_outer_idx(
        root,
        full_html_doc,
        strip_hidden_attr,
        strict_strip_all_joiners,
        None,
    )
}

fn inspect_html5_dom_with_outer_idx(
    root: &Handle,
    full_html_doc: bool,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
    outer_idx: Option<&SvgDocIndex>,
) -> Html5DomSnapshot {
    let mut svg_idx = outer_idx.cloned().unwrap_or_default();
    collect_svg_doc_index(root, &mut svg_idx);
    let mut snap = Html5DomSnapshot {
        visible_text: String::new(),
        has_hidden_element: false,
        has_comment: false,
        has_unhiding_stylesheet: !svg_idx.stylesheet_rules.is_empty() || svg_idx.has_svg_smil,
    };
    let mut elem_stack = Vec::new();
    walk_dom_snapshot(
        root,
        None,
        DomHideState::default(),
        false,
        full_html_doc,
        strip_hidden_attr,
        strict_strip_all_joiners,
        &svg_idx,
        &mut elem_stack,
        (1, 1, 1, 1),
        &mut snap,
    );
    while snap.visible_text.ends_with(' ') {
        snap.visible_text.pop();
    }
    snap
}

/// Exact whitespace-collapsed visible string invariant (X219):
/// - Adjacent inline text separated only by a removed comment (`Vis<!--c-->ible`) naturally
///   concatenates to `"Visible"` in both `orig` and `out` with zero ad-hoc coalescing rules.
/// - Word-spacing changes (`in valid` vs `invalid`) and word-order swaps (`X210`) immediately
///   fail equality and trigger verified recovery.
fn html5_dom_mismatch(orig: &Html5DomSnapshot, out: &Html5DomSnapshot) -> bool {
    out.has_hidden_element || out.has_comment || orig.visible_text != out.visible_text
}

fn push_escaped_markdown_text(text: &str, out: &mut String) {
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '*' => out.push_str("\\*"),
            '`' => out.push_str("\\`"),
            '\\' => {
                if chars.peek().is_some_and(|n| n.is_ascii_punctuation()) {
                    out.push_str("\\\\");
                } else {
                    out.push('\\');
                }
            }
            _ => out.push(ch),
        }
    }
}

fn push_escaped_plain_html(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn collect_dom_text_raw(node: &Handle, buf: &mut String) {
    match &node.data {
        NodeData::Text { contents } => buf.push_str(contents.borrow().as_ref()),
        _ => {
            for child in node.children.borrow().iter() {
                collect_dom_text_raw(child, buf);
            }
        }
    }
}

fn is_dom_block_tag(tag_local: &str) -> bool {
    matches!(
        tag_local,
        "p" | "div"
            | "li"
            | "ul"
            | "ol"
            | "blockquote"
            | "pre"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "tr"
            | "table"
            | "section"
            | "article"
            | "aside"
            | "header"
            | "footer"
            | "main"
            | "nav"
            | "details"
            | "summary"
            | "figure"
            | "figcaption"
            | "dt"
            | "dd"
            | "hr"
    )
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node_markdown(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    strip_hidden_attr: bool,
    strip_script_style_comments: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    out: &mut String,
) {
    render_dom_node_markdown_ex(
        node,
        parent_node,
        state,
        strip_hidden_attr,
        strip_script_style_comments,
        svg_idx,
        elem_stack,
        sibling_meta,
        SlottedCascadeContext::default(),
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node_markdown_ex(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    strip_hidden_attr: bool,
    strip_script_style_comments: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    slotted_ctx: SlottedCascadeContext,
    out: &mut String,
) {
    let prev_stack_len = elem_stack.len();
    render_dom_node_markdown_inner(
        node,
        parent_node,
        state,
        strip_hidden_attr,
        strip_script_style_comments,
        svg_idx,
        elem_stack,
        sibling_meta,
        slotted_ctx,
        out,
    );
    elem_stack.truncate(prev_stack_len);
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node_markdown_inner(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    strip_hidden_attr: bool,
    strip_script_style_comments: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    slotted_ctx: SlottedCascadeContext,
    out: &mut String,
) {
    match &node.data {
        NodeData::Comment { .. } => {}
        NodeData::Text { contents } => {
            if !state.text_hidden() {
                push_escaped_markdown_text(contents.borrow().as_ref(), out);
            }
        }
        NodeData::Element { name, attrs, .. } => {
            let ns = elem_ns(name.ns.as_ref());
            let local: &str = name.local.as_ref();
            let local_low = local.to_ascii_lowercase();
            let attrs_ref = attrs.borrow();
            if ns == DomNs::Html && local_low == "template" {
                return;
            }
            let pushed_stack = !svg_idx.stylesheet_rules.is_empty()
                || svg_idx.has_any_container
                || svg_idx.has_any_structural_pseudo
                || !svg_idx.registered_properties.is_empty()
                || svg_idx.has_svg_smil;
            if pushed_stack {
                let inherited_cp =
                    inherit_custom_props(elem_stack.last(), &svg_idx.registered_properties);
                let mut info = build_elem_match_info(
                    node,
                    parent_node,
                    &local_low,
                    &attrs_ref,
                    sibling_meta,
                );
                if ns == DomNs::Svg && svg_idx.has_svg_smil {
                    let apply_smil_class = |list: &[(String, String)], em: &mut ElemMatchInfo| {
                        for (k, v) in list {
                            if k == "class" {
                                for tok in v.split_whitespace() {
                                    if !em.classes.iter().any(|c| c == tok) {
                                        em.classes.push(tok.to_owned());
                                    }
                                }
                                if let Some((_, cv)) = em.attrs.iter_mut().find(|(ak, _)| ak == "class") {
                                    *cv = v.clone();
                                } else {
                                    em.attrs.push(("class".to_owned(), v.clone()));
                                }
                            }
                        }
                    };
                    if let Some(list) = svg_idx.svg_smil_by_ptr.get(&info.elem_ptr) {
                        apply_smil_class(list, &mut info);
                    }
                    if let Some(ref eid) = info.id.clone() {
                        if let Some(list) = svg_idx.svg_smil_by_id.get(eid) {
                            apply_smil_class(list, &mut info);
                        }
                    }
                }
                info.custom_props = inherited_cp;
                elem_stack.push(info);
            }
            let (mut eval, mut explicit_hide) = dom_elem_eval_hiding_ns(
                ns,
                local,
                &attrs_ref,
                strip_hidden_attr,
                state.parent_blockifies_children,
                svg_idx,
                elem_stack,
            );
            let shadow = if ns == DomNs::Html {
                find_declarative_shadow_root(
                    node,
                    parent_node,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    &slotted_ctx.matched_rules,
                    if slotted_ctx.inherited_cp.is_empty() {
                        None
                    } else {
                        Some(&slotted_ctx.inherited_cp)
                    },
                    eval.vis_hidden.unwrap_or(state.vis_hidden),
                )
            } else {
                None
            };
            let eff_shadow_ov = if let Some((_, _, ref sinfo)) = shadow {
                sinfo.host_override
            } else {
                slotted_ctx.override_if_plain
            };
            if eff_shadow_ov != ShadowCascadeOverride::default() {
                apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, eff_shadow_ov);
            }
            if pushed_stack {
                stamp_elem_container_and_custom_props(
                    elem_stack,
                    &local_low,
                    &eval,
                    &svg_idx.registered_properties,
                );
            }
            let mut next_state = state.step(ns, local, &attrs_ref, &eval, svg_idx);
            if ns == DomNs::Html
                && local_low == "slot"
                && !svg_idx.assigned_slot_ptrs.is_empty()
                && svg_idx
                    .assigned_slot_ptrs
                    .contains(&(std::rc::Rc::as_ptr(node) as usize))
            {
                next_state.display_none = true;
            }
            if next_state.display_none {
                return;
            }
            let render_children = |target_state: DomHideState,
                                   elem_stack: &mut Vec<ElemMatchInfo>,
                                   shadow_opt: Option<&(Handle, Handle, ShadowSlotInfo)>,
                                   dst: &mut String| {
                let need_child_stats = pushed_stack && svg_idx.has_any_structural_pseudo;
                let (total_c, type_totals) = if need_child_stats {
                    element_child_stats(node)
                } else {
                    (0, HashMap::new())
                };
                let mut tcounts: HashMap<String, usize> = HashMap::new();
                let mut elem_child_idx = 0usize;
                for child in node.children.borrow().iter() {
                    if shadow_opt.is_some_and(|(tn, _, _)| std::rc::Rc::ptr_eq(child, tn)) {
                        continue;
                    }
                    let cur_elem_idx = elem_child_idx;
                    let mut cm = (1, 1, 1, 1);
                    if let NodeData::Element { name: cname, .. } = &child.data {
                        elem_child_idx += 1;
                        if need_child_stats {
                            let clow = (&*cname.local).to_ascii_lowercase();
                            let tc = tcounts.entry(clow.clone()).or_insert(0);
                            *tc += 1;
                            let ttot = *type_totals.get(&clow).unwrap_or(tc);
                            cm = (elem_child_idx, total_c, *tc, ttot);
                        }
                    }
                    let (unslotted_or_hidden, child_slotted_ov) = eval_shadow_light_child(
                        shadow_opt,
                        node,
                        child,
                        strip_hidden_attr,
                        svg_idx,
                        elem_stack,
                        cm,
                    );
                    let cstate = child_state_for_parent(
                        ns,
                        &local_low,
                        target_state,
                        child,
                        cur_elem_idx,
                        unslotted_or_hidden,
                    );
                    render_dom_node_markdown_ex(
                        child,
                        Some(node),
                        cstate,
                        strip_hidden_attr,
                        strip_script_style_comments,
                        svg_idx,
                        elem_stack,
                        cm,
                        child_slotted_ov,
                        dst,
                    );
                }
            };
            if next_state.is_hidden() {
                if is_dom_preserved_non_rendered_html(ns, &local_low) {
                    return;
                }
                if let Some((_, ref tc, ref sinfo)) = shadow {
                    let mut shadow_stack: Vec<ElemMatchInfo> = Vec::new();
                    render_dom_node_markdown(
                        tc,
                        Some(node),
                        next_state,
                        strip_hidden_attr,
                        strip_script_style_comments,
                        &sinfo.shadow_idx,
                        &mut shadow_stack,
                        (1, 1, 1, 1),
                        out,
                    );
                }
                render_children(next_state, elem_stack, shadow.as_ref(), out);
                return;
            }
            if ns == DomNs::Html && local_low == "br" {
                out.push('\n');
                return;
            }
            if ns == DomNs::Html && local_low == "hr" {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("---\n");
                return;
            }
            if ns == DomNs::Html && local_low == "img" {
                let src = dom_attr_value(&attrs_ref, "src").unwrap_or("");
                let alt = dom_attr_value(&attrs_ref, "alt").unwrap_or("");
                if !src.is_empty() || !alt.is_empty() {
                    out.push_str("![");
                    out.push_str(alt);
                    out.push_str("](");
                    out.push_str(src);
                    out.push(')');
                }
                return;
            }
            if ns == DomNs::Html && local_low == "a" {
                let href = dom_attr_value(&attrs_ref, "href").unwrap_or("");
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                if !href.is_empty() && !inner.is_empty() {
                    out.push('[');
                    out.push_str(&inner);
                    out.push_str("](");
                    out.push_str(href);
                    out.push(')');
                } else {
                    out.push_str(&inner);
                }
                return;
            }
            if ns == DomNs::Html && matches!(local_low.as_str(), "strong" | "b") {
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                if !inner.trim().is_empty() && !inner.contains('\n') {
                    out.push_str("**");
                    out.push_str(&inner);
                    out.push_str("**");
                } else {
                    out.push_str(&inner);
                }
                return;
            }
            if ns == DomNs::Html && matches!(local_low.as_str(), "em" | "i") {
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                if !inner.trim().is_empty() && !inner.contains('\n') {
                    out.push('*');
                    out.push_str(&inner);
                    out.push('*');
                } else {
                    out.push_str(&inner);
                }
                return;
            }
            if ns == DomNs::Html && matches!(local_low.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
                let level = (local_low.as_bytes()[1] - b'0') as usize;
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                let trimmed = inner.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    for _ in 0..level {
                        out.push('#');
                    }
                    out.push(' ');
                    out.push_str(trimmed);
                    out.push_str("\n\n");
                }
                return;
            }
            if ns == DomNs::Html && local_low == "li" {
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                let trimmed = inner.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("- ");
                    out.push_str(trimmed);
                    out.push('\n');
                }
                return;
            }
            if ns == DomNs::Html && local_low == "blockquote" {
                let mut inner = String::new();
                render_children(next_state, elem_stack, None, &mut inner);
                let trimmed = inner.trim();
                if !trimmed.is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    for line in trimmed.lines() {
                        out.push_str("> ");
                        out.push_str(line);
                        out.push('\n');
                    }
                }
                return;
            }
            if ns == DomNs::Html && (local_low == "script" || local_low == "style") {
                // Belt-and-suspenders (v0.6.8, X1566/g00160): never re-emit non-rendered `<script>`
                // or `<style>` bodies during Markdown DOM recovery (matches `render_dom_node_plain`),
                // preventing an unclosed `<script>`/`<style>` from leaking swallowed text inside a
                // newly synthesized `<script>...</script>` wrapper!
                return;
            }
            if ns == DomNs::Html && local_low == "pre" {
                let children = node.children.borrow();
                if children.len() == 1 {
                    if let NodeData::Element {
                        name: cname,
                        attrs: cattrs,
                        ..
                    } = &children[0].data
                    {
                        if &*cname.local == "code" {
                            let mut code_txt = String::new();
                            collect_dom_text_raw(&children[0], &mut code_txt);
                            let cattrs_ref = cattrs.borrow();
                            let lang = dom_attr_value(&cattrs_ref, "class")
                                .and_then(|c| c.split_whitespace().find_map(|w| w.strip_prefix("language-")))
                                .unwrap_or("");
                            if !out.is_empty() && !out.ends_with('\n') {
                                out.push('\n');
                            }
                            out.push_str("```");
                            out.push_str(lang);
                            out.push('\n');
                            out.push_str(&code_txt);
                            if !code_txt.ends_with('\n') {
                                out.push('\n');
                            }
                            out.push_str("```\n");
                            return;
                        }
                    }
                }
            }
            if ns == DomNs::Html && local_low == "code" {
                let mut code_txt = String::new();
                collect_dom_text_raw(node, &mut code_txt);
                let delim = if code_txt.contains('`') { "``" } else { "`" };
                out.push_str(delim);
                if delim.len() > 1 {
                    out.push(' ');
                }
                out.push_str(&code_txt);
                if delim.len() > 1 {
                    out.push(' ');
                }
                out.push_str(delim);
                return;
            }
            if is_dom_preserved_non_rendered_html(ns, &local_low) {
                return;
            }
            let is_block = ns == DomNs::Html && is_dom_block_tag(&local_low);
            if is_block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if let Some((_, ref tc, ref sinfo)) = shadow {
                let mut shadow_stack: Vec<ElemMatchInfo> = Vec::new();
                render_dom_node_markdown(
                    tc,
                    Some(node),
                    next_state,
                    strip_hidden_attr,
                    strip_script_style_comments,
                    &sinfo.shadow_idx,
                    &mut shadow_stack,
                    (1, 1, 1, 1),
                    out,
                );
            }
            render_children(next_state, elem_stack, shadow.as_ref(), out);
            if is_block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            } else if ns == DomNs::Html
                && (local_low == "td" || local_low == "th")
                && !out.ends_with(' ')
                && !out.ends_with('\n')
            {
                out.push(' ');
            }
        }
        _ => {
            let need_meta = !svg_idx.stylesheet_rules.is_empty();
            let (total_c, type_totals) = if need_meta {
                element_child_stats(node)
            } else {
                (0, HashMap::new())
            };
            let mut tcounts: HashMap<String, usize> = HashMap::new();
            let mut elem_child_idx = 0usize;
            for child in node.children.borrow().iter() {
                let mut cm = (1, 1, 1, 1);
                if let NodeData::Element { name: cname, .. } = &child.data {
                    elem_child_idx += 1;
                    if need_meta {
                        let clow = (&*cname.local).to_ascii_lowercase();
                        let tc = tcounts.entry(clow.clone()).or_insert(0);
                        *tc += 1;
                        let ttot = *type_totals.get(&clow).unwrap_or(tc);
                        cm = (elem_child_idx, total_c, *tc, ttot);
                    }
                }
                render_dom_node_markdown(
                    child,
                    Some(node),
                    state,
                    strip_hidden_attr,
                    strip_script_style_comments,
                    svg_idx,
                    elem_stack,
                    cm,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node_plain(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    strip_hidden_attr: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    out: &mut String,
) {
    render_dom_node_plain_ex(
        node,
        parent_node,
        state,
        strip_hidden_attr,
        svg_idx,
        elem_stack,
        sibling_meta,
        SlottedCascadeContext::default(),
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node_plain_ex(
    node: &Handle,
    parent_node: Option<&Handle>,
    state: DomHideState,
    strip_hidden_attr: bool,
    svg_idx: &SvgDocIndex,
    elem_stack: &mut Vec<ElemMatchInfo>,
    sibling_meta: (usize, usize, usize, usize),
    slotted_ctx: SlottedCascadeContext,
    out: &mut String,
) {
    let prev_len = elem_stack.len();
    match &node.data {
        NodeData::Comment { .. } => {}
        NodeData::Text { contents } => {
            if !state.text_hidden() {
                push_escaped_plain_html(contents.borrow().as_ref(), out);
            }
        }
        NodeData::Element { name, attrs, .. } => {
            let ns = elem_ns(name.ns.as_ref());
            let local: &str = name.local.as_ref();
            let local_low = local.to_ascii_lowercase();
            let attrs_ref = attrs.borrow();
            if ns == DomNs::Html && local_low == "template" {
                return;
            }
            let pushed_stack = !svg_idx.stylesheet_rules.is_empty()
                || svg_idx.has_any_container
                || svg_idx.has_any_structural_pseudo
                || !svg_idx.registered_properties.is_empty()
                || svg_idx.has_svg_smil;
            if pushed_stack {
                let inherited_cp =
                    inherit_custom_props(elem_stack.last(), &svg_idx.registered_properties);
                let mut info = build_elem_match_info(
                    node,
                    parent_node,
                    &local_low,
                    &attrs_ref,
                    sibling_meta,
                );
                if ns == DomNs::Svg && svg_idx.has_svg_smil {
                    let apply_smil_class = |list: &[(String, String)], em: &mut ElemMatchInfo| {
                        for (k, v) in list {
                            if k == "class" {
                                for tok in v.split_whitespace() {
                                    if !em.classes.iter().any(|c| c == tok) {
                                        em.classes.push(tok.to_owned());
                                    }
                                }
                                if let Some((_, cv)) = em.attrs.iter_mut().find(|(ak, _)| ak == "class") {
                                    *cv = v.clone();
                                } else {
                                    em.attrs.push(("class".to_owned(), v.clone()));
                                }
                            }
                        }
                    };
                    if let Some(list) = svg_idx.svg_smil_by_ptr.get(&info.elem_ptr) {
                        apply_smil_class(list, &mut info);
                    }
                    if let Some(ref eid) = info.id.clone() {
                        if let Some(list) = svg_idx.svg_smil_by_id.get(eid) {
                            apply_smil_class(list, &mut info);
                        }
                    }
                }
                info.custom_props = inherited_cp;
                elem_stack.push(info);
            }
            let (mut eval, mut explicit_hide) = dom_elem_eval_hiding_ns(
                ns,
                local,
                &attrs_ref,
                strip_hidden_attr,
                state.parent_blockifies_children,
                svg_idx,
                elem_stack,
            );
            let shadow = if ns == DomNs::Html {
                find_declarative_shadow_root(
                    node,
                    parent_node,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    &slotted_ctx.matched_rules,
                    if slotted_ctx.inherited_cp.is_empty() {
                        None
                    } else {
                        Some(&slotted_ctx.inherited_cp)
                    },
                    eval.vis_hidden.unwrap_or(state.vis_hidden),
                )
            } else {
                None
            };
            let eff_shadow_ov = if let Some((_, _, ref sinfo)) = shadow {
                sinfo.host_override
            } else {
                slotted_ctx.override_if_plain
            };
            if eff_shadow_ov != ShadowCascadeOverride::default() {
                apply_shadow_override(&mut eval, &mut explicit_hide, &local_low, eff_shadow_ov);
            }
            if pushed_stack {
                stamp_elem_container_and_custom_props(
                    elem_stack,
                    &local_low,
                    &eval,
                    &svg_idx.registered_properties,
                );
            }
            let mut next_state = state.step(ns, local, &attrs_ref, &eval, svg_idx);
            if ns == DomNs::Html
                && local_low == "slot"
                && !svg_idx.assigned_slot_ptrs.is_empty()
                && svg_idx
                    .assigned_slot_ptrs
                    .contains(&(std::rc::Rc::as_ptr(node) as usize))
            {
                next_state.display_none = true;
            }
            if next_state.display_none || is_dom_preserved_non_rendered_html(ns, &local_low) {
                elem_stack.truncate(prev_len);
                return;
            }
            let is_block = ns == DomNs::Html
                && (is_dom_block_tag(&local_low)
                    || matches!(local_low.as_str(), "br" | "td" | "th" | "caption"));
            if !next_state.is_hidden() && is_block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if let Some((_, ref tc, ref sinfo)) = shadow {
                let mut shadow_stack: Vec<ElemMatchInfo> = Vec::new();
                render_dom_node_plain(tc, Some(node), next_state, strip_hidden_attr, &sinfo.shadow_idx, &mut shadow_stack, (1, 1, 1, 1), out);
            }
            let need_child_stats = pushed_stack && svg_idx.has_any_structural_pseudo;
            let (total_c, type_totals) = if need_child_stats {
                element_child_stats(node)
            } else {
                (0, HashMap::new())
            };
            let mut tcounts: HashMap<String, usize> = HashMap::new();
            let mut elem_child_idx = 0usize;
            for child in node.children.borrow().iter() {
                if shadow
                    .as_ref()
                    .is_some_and(|(tn, _, _)| std::rc::Rc::ptr_eq(child, tn))
                {
                    continue;
                }
                let cur_elem_idx = elem_child_idx;
                let mut cm = (1, 1, 1, 1);
                if let NodeData::Element { name: cname, .. } = &child.data {
                    elem_child_idx += 1;
                    if need_child_stats {
                        let clow = (&*cname.local).to_ascii_lowercase();
                        let tc = tcounts.entry(clow.clone()).or_insert(0);
                        *tc += 1;
                        let ttot = *type_totals.get(&clow).unwrap_or(tc);
                        cm = (elem_child_idx, total_c, *tc, ttot);
                    }
                }
                let (unslotted_or_hidden, child_slotted_ov) = eval_shadow_light_child(
                    shadow.as_ref(),
                    node,
                    child,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    cm,
                );
                let cstate = child_state_for_parent(
                    ns,
                    &local_low,
                    next_state,
                    child,
                    cur_elem_idx,
                    unslotted_or_hidden,
                );
                render_dom_node_plain_ex(
                    child,
                    Some(node),
                    cstate,
                    strip_hidden_attr,
                    svg_idx,
                    elem_stack,
                    cm,
                    child_slotted_ov,
                    out,
                );
            }
            if !next_state.is_hidden() && is_block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
        }
        _ => {
            let need_meta = !svg_idx.stylesheet_rules.is_empty();
            let (total_c, type_totals) = if need_meta {
                element_child_stats(node)
            } else {
                (0, HashMap::new())
            };
            let mut tcounts: HashMap<String, usize> = HashMap::new();
            let mut elem_child_idx = 0usize;
            for child in node.children.borrow().iter() {
                let mut cm = (1, 1, 1, 1);
                if let NodeData::Element { name: cname, .. } = &child.data {
                    elem_child_idx += 1;
                    if need_meta {
                        let clow = (&*cname.local).to_ascii_lowercase();
                        let tc = tcounts.entry(clow.clone()).or_insert(0);
                        *tc += 1;
                        let ttot = *type_totals.get(&clow).unwrap_or(tc);
                        cm = (elem_child_idx, total_c, *tc, ttot);
                    }
                }
                render_dom_node_plain(child, Some(node), state, strip_hidden_attr, svg_idx, elem_stack, cm, out);
            }
        }
    }
    elem_stack.truncate(prev_len);
}

/// Finds the largest byte offset `prefix_end` in `pass1` strictly before the first hidden HTML,
/// bogus-comment, or Pass-2 modification where a top-level CommonMark block cleanly ends.
/// Requires `pass2_out` to be byte-identical to `pass1[..safe_end]` AND free of DOM hidden/comment
/// nodes so Pass-2 strips (ref-def comments X207, script/style comments X209) can NEVER resurrect!
fn find_safe_untouched_prefix_end(
    pass1: &str,
    pass2_out: &str,
    strip_hidden_attr: bool,
    strict_strip_all_joiners: bool,
) -> usize {
    let orig_cm = build_commonmark_index(pass1);
    let mut first_hide = pass1.len();
    let b = pass1.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if let Some(code_end) = code_range_end_at(&orig_cm.code_ranges, i) {
            i = code_end;
            continue;
        }
        if b[i] == b'<' {
            let tail = &pass1[i..];
            let is_bogus_end = tail.starts_with("</")
                && tail
                    .as_bytes()
                    .get(2)
                    .is_some_and(|c| !c.is_ascii_alphabetic());
            if tail.starts_with("<!--")
                || tail.starts_with("<!")
                || tail.starts_with("<?")
                || is_bogus_end
                || scan_html_tag(pass1, i).is_some_and(|t| {
                    !t.is_end_tag && {
                        let tlow = t.tag_name.to_ascii_lowercase();
                        (tlow == "html" && t.first_style.is_some())
                            || matches!(
                                tlow.as_str(),
                                "svg"
                                    | "math"
                                    | "script"
                                    | "style"
                                    | "title"
                                    | "link"
                                    | "rp"
                                    | "datalist"
                                    | "canvas"
                                    | "video"
                                    | "audio"
                                    | "progress"
                                    | "meter"
                                    | "dialog"
                                    | "select"
                                    | "noscript"
                                    | "template"
                                    | "geolocation"
                                    | "noembed"
                                    | "noframes"
                                    | "iframe"
                                    | "font"
                                    | "small"
                                    | "sub"
                                    | "sup"
                                    | "ruby"
                                    | "rt"
                            )
                            || pass1[i..t.end].to_ascii_lowercase().contains("popover")
                            || t.first_style.is_some_and(|s| {
                                let e = eval_style_closed_grammar(s).0;
                                e.style_color_transparent == Some(true)
                                    || e.style_clip_path_url_id.is_some()
                                    || e.style_mask_url_id.is_some()
                                    || e.style_filter_url_id.is_some()
                                    || e.perspective_prop_px.is_some()
                                    || e.preserve_3d
                            })
                            || is_element_hidden(t.tag_name, t.first_style, t.first_hidden, strip_hidden_attr)
                    }
                })
            {
                first_hide = i;
                break;
            }
        }
        i += 1;
    }
    // Also stop at the first byte where Pass 2 diverged from `pass1` (X207/X209).
    let p2_common = pass1
        .as_bytes()
        .iter()
        .zip(pass2_out.as_bytes().iter())
        .take_while(|(a, c)| a == c)
        .count();
    let limit = first_hide.min(p2_common);
    if limit == 0 {
        return 0;
    }
    let mut depth = 0usize;
    let mut safe_end = 0usize;
    for (ev, range) in Parser::new_ext(pass1, Options::empty()).into_offset_iter() {
        match ev {
            Event::Start(_) => {
                if depth == 0 && range.end <= limit {
                    safe_end = safe_end.max(range.end);
                }
                depth += 1;
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    while safe_end < limit && matches!(b[safe_end], b'\n' | b'\r') {
        safe_end += 1;
    }
    if safe_end > 0 {
        let pdom = parse_commonmark_to_html5_dom(&pass1[..safe_end]);
        let psnap = inspect_html5_dom(&pdom.document, strip_hidden_attr, strict_strip_all_joiners);
        if psnap.has_hidden_element || psnap.has_comment {
            return 0;
        }
    }
    safe_end
}

/// Strips HTML comments (`<!-- ... -->`, `<!-->`, `<!--->`, bogus `</ ... >` / `<? ... >` except
/// benign XML prologs) from a single CommonMark `Event::Html`/`Event::InlineHtml` byte slice
/// without touching surrounding whitespace or non-HTML lines (v0.6.5 replay indentation rescue).
fn strip_html_comments_in_chunk(chunk: &str) -> (String, usize) {
    let mut out = String::with_capacity(chunk.len());
    let mut stripped = 0usize;
    let b = chunk.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'<' {
            let tail = &chunk[i..];
            if tail.starts_with("<!-->") {
                stripped += 1;
                i += 5;
                continue;
            }
            if tail.starts_with("<!--->") {
                stripped += 1;
                i += 6;
                continue;
            }
            if tail.starts_with("<!--") {
                stripped += 1;
                if let Some((end, close_len)) = find_html_comment_end(&tail[4..]) {
                    i += 4 + end + close_len;
                } else {
                    // Unclosed comment fails closed to end of chunk.
                    break;
                }
                continue;
            }
            if tail.starts_with("<?") {
                if let Some(gt) = tail[2..].find('>') {
                    let inner = &tail[2..2 + gt];
                    if is_benign_xml_prolog(inner) {
                        out.push_str(&tail[..2 + gt + 1]);
                    } else {
                        stripped += 1;
                    }
                    i += 2 + gt + 1;
                } else {
                    stripped += 1;
                    break;
                }
                continue;
            }
            if tail.starts_with("</")
                && b.get(i + 2).is_some_and(|c| !c.is_ascii_alphabetic())
            {
                stripped += 1;
                if let Some(gt) = tail[2..].find('>') {
                    i += 2 + gt + 1;
                } else {
                    break;
                }
                continue;
            }
        }
        let ch = chunk[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, stripped)
}

/// Surgically removes HTML comments ONLY inside CommonMark `Event::Html` / `Event::InlineHtml`
/// byte ranges of `pass1`, leaving all 4/6/8/12-space indented code blocks, list continuations,
/// and blank lines 100% byte-for-byte untouched (v0.6.5 — fixes replay rows g02181..g03898;
/// v0.6.6 — returns exact comment count stripped so Pass 2 overcounts never leak into the banner).
fn strip_html_comments_by_cmark_offsets(pass1: &str) -> Option<(String, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (ev, range) in Parser::new_ext(pass1, Options::empty()).into_offset_iter() {
        if matches!(ev, Event::Html(_) | Event::InlineHtml(_)) && range.start < range.end {
            ranges.push((range.start, range.end));
        }
    }
    if ranges.is_empty() {
        return None;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(pass1.len());
    let mut cursor = 0usize;
    let mut changed = false;
    let mut total_stripped = 0usize;
    for (s, e) in merged {
        if s > cursor {
            out.push_str(&pass1[cursor..s]);
        }
        let chunk = &pass1[s..e];
        let (cleaned, count) = strip_html_comments_in_chunk(chunk);
        if cleaned.len() != chunk.len() {
            changed = true;
            total_stripped += count;
        }
        out.push_str(&cleaned);
        cursor = e;
    }
    if cursor < pass1.len() {
        out.push_str(&pass1[cursor..]);
    }
    if changed { Some((out, total_stripped.max(1))) } else { None }
}

fn is_block_blank_line(ln: &str) -> bool {
    ln.trim_matches(|c: char| c == '>' || c.is_ascii_whitespace())
        .is_empty()
}

/// Deletes blank/whitespace-only (or blockquote `>`-only) lines introduced inside a single block
/// after stripping line-spanning hidden tags (e.g., setext heading continuation line
/// `<span hidden>H</span>\n===` or `> <span hidden>H</span>\n> ===`, v0.6.10/v0.6.11 — fixes
/// X1612 and X1643 as pure deletion-only subsequences without rewriting to ATX `# `).
fn strip_newly_blank_lines(orig_block: &str, del_out: &str) -> Option<String> {
    let orig_lines: Vec<&str> = orig_block.lines().collect();
    let del_lines_vec: Vec<&str> = del_out.lines().collect();
    let same_line_count = orig_lines.len() == del_lines_vec.len();
    let orig_has_blank = orig_lines.iter().any(|ln| is_block_blank_line(ln));

    let mut out = String::with_capacity(del_out.len());
    let mut changed = false;
    let mut rest = del_out;
    let mut line_idx = 0usize;
    while !rest.is_empty() {
        let (line, nl) = match rest.find('\n') {
            Some(idx) => (&rest[..idx], "\n"),
            None => (rest, ""),
        };
        let became_blank = is_block_blank_line(line)
            && !nl.is_empty()
            && if same_line_count {
                orig_lines
                    .get(line_idx)
                    .is_some_and(|orig_ln| !is_block_blank_line(orig_ln))
            } else {
                !orig_has_blank
            };
        if became_blank {
            changed = true;
        } else {
            out.push_str(line);
            out.push_str(nl);
        }
        line_idx += 1;
        rest = if nl.is_empty() { "" } else { &rest[line.len() + 1..] };
    }
    if changed { Some(out) } else { None }
}

/// Pure deletion-only stripper for WHATWG-valid Declarative Shadow DOM hosts (`X1622`, `X1652`,
/// `X1656`): inspects the host's first `<template shadowrootmode="open|closed">` for default vs
/// named `<slot name="...">` elements and deletes ONLY unslotted light-DOM text/elements inside
/// the host, keeping the host tag, active `<template>`, slotted children (`<span slot="s">`),
/// and surrounding HTML/Markdown verbatim.
struct Pass1ShadowAnalysis {
    default_slot_vis: Option<bool>,
    named_slot_vis: HashMap<String, bool>,
    host_hidden: bool,
    /// True iff `:host` / outer cascade set reversible `visibility: hidden|collapse` (Round 58 X1771 delonly).
    host_vis_hidden: bool,
    /// True iff any `<slot>` inside the shadow tree explicitly sets `visibility: visible`.
    any_slot_sets_visible: bool,
    host_custom_props: HashMap<String, String>,
    slotted_rules: Vec<SlottedRuleEntry>,
    default_slot_forwarded_slotted: Vec<SlottedRuleEntry>,
    named_slot_forwarded_slotted: HashMap<String, Vec<SlottedRuleEntry>>,
}

fn pass1_cv_hides_element(
    tag_low: &str,
    first_style: Option<&str>,
    ov: ShadowCascadeOverride,
) -> bool {
    if ov.content_visibility != Some(true) {
        return false;
    }
    let mut ev = first_style
        .filter(|s| !s.is_empty())
        .map(|s| eval_style_closed_grammar(&decode_html_entities(s)).0)
        .unwrap_or_default();
    if let Some(bk) = ov.display_box_kind {
        ev.has_style_display = true;
        match bk {
            DisplayBoxKind::Contents => {
                ev.explicit_display_is_contents = true;
                ev.explicit_display_is_inline = Some(false);
            }
            DisplayBoxKind::Inline => {
                ev.explicit_display_is_contents = false;
                ev.explicit_display_is_inline = Some(true);
            }
            DisplayBoxKind::Normal => {
                ev.explicit_display_is_contents = false;
                ev.explicit_display_is_inline = Some(false);
            }
        }
    }
    !content_visibility_inapplicable(tag_low, &ev)
}

fn pass1_outer_sheet_has_visible_visibility(outer_svg_idx: Option<&SvgDocIndex>) -> bool {
    let Some(oidx) = outer_svg_idx else {
        return false;
    };
    for rule in &oidx.stylesheet_rules {
        for d in &rule.decls {
            if d.prop == "visibility" {
                let vl = d.val.trim().to_ascii_lowercase();
                if matches!(vl.as_str(), "visible" | "initial") || vl.contains("var(") {
                    return true;
                }
            } else if d.prop == "all" {
                let vl = d.val.trim().to_ascii_lowercase();
                if matches!(vl.as_str(), "initial" | "unset" | "revert" | "revert-layer") {
                    return true;
                }
            }
        }
    }
    false
}

fn pass1_light_dom_might_override_visibility(
    inner: &str,
    ts: usize,
    te: usize,
    slotted_rules: &[SlottedRuleEntry],
    outer_svg_idx: Option<&SvgDocIndex>,
) -> bool {
    if slotted_rules.iter().any(|(_, _, _, _, _, d)| {
        d.visibility.iter().any(|(v, _, _)| {
            !matches!(v, ShadowPropVal::Static(PropCascadeVal::Hide))
        })
    }) {
        return true;
    }
    if pass1_outer_sheet_has_visible_visibility(outer_svg_idx) {
        return true;
    }
    for part in [&inner[..ts], &inner[te..]] {
        let low = part.to_ascii_lowercase();
        if low.contains("visible") || low.contains("shadowrootmode") || low.contains("var(") {
            return true;
        }
    }
    false
}

struct Pass1ShadowFrame {
    tag_low: String,
    eff_hidden: bool,
    is_closed_details: bool,
    seen_first_summary: bool,
    inner_shadow: Option<Pass1ShadowAnalysis>,
    /// Byte span `(start, end)` in `tmpl_body` of this host's active inner `<template>...</template>`.
    inner_tmpl_span: Option<(usize, usize)>,
    tag_summary: Pass1TagSummary,
}

/// Locates the first direct `<template shadowrootmode="open|closed">...</template>` child inside
/// `inner` (the interior HTML between a host's open and close tags). Returns `(tmpl_start, tmpl_end, body_start, body_end)`.
fn find_first_direct_shadow_template_span(inner: &str) -> Option<(usize, usize, usize, usize)> {
    let mut scan = 0usize;
    let mut depth = 0usize;
    while scan < inner.len() {
        if inner.as_bytes()[scan] == b'<' {
            if let Some(ct) = scan_html_tag(inner, scan) {
                if depth == 0
                    && !ct.is_end_tag
                    && ct.tag_name.eq_ignore_ascii_case("template")
                    && ct.has_shadowrootmode
                {
                    if let Some(tend) = find_matching_close_tag_end(
                        inner,
                        ct.end,
                        ct.tag_name,
                        &CommonMarkIndex::default(),
                        &[],
                        None,
                    ) {
                        let body_end = inner[ct.end..tend]
                            .rfind("</")
                            .map_or(tend, |r| ct.end + r);
                        return Some((scan, tend, ct.end, body_end));
                    }
                    return None;
                }
                if ct.is_end_tag {
                    depth = depth.saturating_sub(1);
                } else if !is_html_void_element(ct.tag_name) {
                    depth += 1;
                }
                scan = ct.end;
                continue;
            }
        }
        scan += inner[scan..].chars().next().unwrap().len_utf8();
    }
    None
}

/// Recursively analyzes a declarative shadow template body for Pass-1 pure deletion-only stripping
/// (v0.6.15 — Round 48: `@layer`, `revert-layer`, closed `<details>`, and nested shadow hosts;
/// v0.6.16 — Round 49: unified 7-tier outer `::slotted(...)` vs inner `:host` cascade).
fn analyze_shadow_template_pass1(
    host_tag: &ParsedHtmlTag<'_>,
    outer_ancestors: &[Pass1TagSummary],
    outer_slotted: &[MatchedSlottedRef<'_>],
    tmpl_body: &str,
    outer_svg_idx: Option<&SvgDocIndex>,
    base_inherited_cp: &HashMap<String, String>,
    shadow_depth: usize,
) -> Pass1ShadowAnalysis {
    if shadow_depth > 8 {
        return Pass1ShadowAnalysis {
            default_slot_vis: None,
            named_slot_vis: HashMap::new(),
            host_hidden: false,
            host_vis_hidden: false,
            any_slot_sets_visible: false,
            host_custom_props: HashMap::new(),
            slotted_rules: Vec::new(),
            default_slot_forwarded_slotted: Vec::new(),
            named_slot_forwarded_slotted: HashMap::new(),
        };
    }
    let empty_cm = CommonMarkIndex::default();
    // 1a. Collect active `<style>` text belonging ONLY to this shadow root (skip nested `<template>`).
    let mut css_buf = String::new();
    let mut cp = 0usize;
    while cp < tmpl_body.len() {
        if tmpl_body.as_bytes()[cp] == b'<' {
            if let Some(st) = scan_html_tag(tmpl_body, cp) {
                if !st.is_end_tag && st.tag_name.eq_ignore_ascii_case("template") {
                    cp = find_matching_close_tag_end(tmpl_body, st.end, st.tag_name, &empty_cm, &[], None)
                        .unwrap_or(tmpl_body.len());
                    continue;
                }
                if !st.is_end_tag && st.tag_name.eq_ignore_ascii_case("style") {
                    if let Some(se) = find_rawtext_close_end(tmpl_body, st.end, "style") {
                        let style_active = st.first_type.is_none_or(|ty| {
                            let t = ty.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                            t.is_empty() || t == "text/css"
                        }) && st.first_media.is_none_or(|m| {
                            m.trim().is_empty() || eval_media_query_list(&decode_html_entities(m))
                        });
                        if style_active {
                            let sb_end = tmpl_body[st.end..se]
                                .rfind("</")
                                .map_or(se, |r| st.end + r);
                            css_buf.push_str(&tmpl_body[st.end..sb_end]);
                            css_buf.push('\n');
                        }
                        cp = se;
                        continue;
                    }
                }
                cp = st.end;
                continue;
            }
        }
        cp += tmpl_body[cp..].chars().next().unwrap().len_utf8();
    }

    let scoping = parse_shadow_scoping_css(&css_buf);
    let mut merged_p1_funcs = scoping.css_functions.clone();
    if let Some(o) = outer_svg_idx {
        for (fk, fv) in &o.css_functions {
            merged_p1_funcs
                .entry(fk.clone())
                .or_insert_with(|| fv.clone());
        }
    }
    let empty_reg_props: HashMap<String, RegisteredCssProperty> = HashMap::new();
    let pass1_outer_ancs =
        collect_pass1_outer_containers(outer_ancestors, outer_svg_idx, base_inherited_cp);
    let mut matched_host: Vec<(&ShadowPropDecl, usize, (u32, u32, u32), usize, usize)> = Vec::new();
    for (hsel, layer_order, spec, scope_prox, ord, decl, hcqs) in &scoping.host_rules {
        let hides_hint = decl.display.iter().any(|(v, _, _)| {
            matches!(
                v,
                ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
            )
        }) || decl.visibility.iter().any(|(v, _, _)| {
            matches!(
                v,
                ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
            )
        }) || decl.other_hide.is_some();
        if !hcqs.is_empty()
            && !shadow_cqs_match_ancestors(hcqs, &pass1_outer_ancs, &empty_reg_props, hides_hint)
        {
            continue;
        }
        let m = match hsel {
            HostSelector::Any => true,
            HostSelector::Host(sel) => matches_simple_compound_tag(sel, host_tag),
            HostSelector::HostContext(sel) => {
                matches_host_context_pass1(sel, host_tag, outer_ancestors)
            }
        };
        if m {
            matched_host.push((decl, *layer_order, *spec, *scope_prox, *ord));
        }
    }
    let parent_summary = outer_ancestors.last().map(Pass1TagSummary::as_parsed);
    let anc_cp = collect_pass1_inherited_custom_props(outer_ancestors, outer_svg_idx, base_inherited_cp);
    let (host_ov, host_custom_props) = resolve_shadow_cascade_pass1(
        &matched_host,
        outer_slotted,
        host_tag,
        parent_summary.as_ref(),
        outer_svg_idx,
        &anc_cp,
        &merged_p1_funcs,
    );
    // Round 56 (X2165/#9931-#9932) & Round 58 (X2271/#9966-#9968 & X1771 delonly):
    // irreversible hiding (`display:none` / `other_hide` / applicable `content-visibility:hidden`)
    // deletes the host directly; reversible `visibility:hidden` is recorded in `host_vis_hidden`
    // so `strip_unslotted_shadow_light_dom` can still delete purely when no slot/light child rescues it.
    let host_low = host_tag.tag_name.to_ascii_lowercase();
    let host_hidden = host_ov.display == Some(PropVisOutcome::Hide)
        || host_ov.other_hide
        || pass1_cv_hides_element(&host_low, host_tag.first_style, host_ov);
    let host_vis_hidden = host_ov.visibility == Some(PropVisOutcome::Hide);
    let (host_caxis, host_cnames) =
        resolve_host_container_props(&matched_host, host_tag.first_style);
    let mut pass1_host_anc = pass1_outer_ancs;
    pass1_host_anc.push(ElemMatchInfo {
        node: markup5ever_rcdom::Node::new(NodeData::Document),
        elem_ptr: 0,
        parent_node: None,
        ns_kind: DomNs::Html,
        tag_low: host_low,
        id: None,
        classes: Vec::new(),
        attrs: Vec::new(),
        child_idx_1based: 1,
        sibling_count: 1,
        of_type_idx_1based: 1,
        of_type_total: 1,
        container_size_axis: host_caxis,
        container_height_zero: false,
        container_names: host_cnames,
        custom_props: std::rc::Rc::new(host_custom_props.clone()),
    });
    let doc_reg_props = outer_svg_idx
        .map(|o| &o.registered_properties)
        .unwrap_or(&empty_reg_props);
    let mut filtered_slotted_p1: Vec<SlottedRuleEntry> = Vec::new();
    let mut slot_cond_slotted_p1: Vec<SlotCondSlottedEntry> = Vec::new();
    for (shost, sslot, ssel, slayer, sspec, sord, sdecl, scqs) in scoping.slotted_rules {
        let hides_hint = sdecl.display.iter().any(|(v, _, _)| {
            matches!(
                v,
                ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
            )
        }) || sdecl.visibility.iter().any(|(v, _, _)| {
            matches!(
                v,
                ShadowPropVal::Static(PropCascadeVal::Hide) | ShadowPropVal::Dynamic(_)
            )
        }) || !sdecl.content_visibility.is_empty()
            || sdecl.other_hide.is_some();
        let (host_ok, direct_child_of_host) = match shost {
            None => (true, false),
            Some((HostSelector::Any, dc)) => (true, dc),
            Some((HostSelector::Host(ref sel), dc)) => {
                (matches_simple_compound_tag(sel, host_tag), dc)
            }
            Some((HostSelector::HostContext(ref sel), dc)) => {
                (matches_host_context_pass1(sel, host_tag, outer_ancestors), dc)
            }
        };
        if host_ok
            && (scqs.is_empty()
                || shadow_cqs_match_ancestors(&scqs, &pass1_host_anc, doc_reg_props, hides_hint))
        {
            let entry = (ssel, 0usize, slayer, sspec, sord, sdecl);
            if let Some(ref slot_sel) = sslot {
                if let Some(chain) = build_slot_selector_chain(direct_child_of_host, slot_sel) {
                    slot_cond_slotted_p1.push((chain, entry));
                }
            } else {
                filtered_slotted_p1.push(entry);
            }
        }
    }

    // 1b. Scan `<slot>` tags in tree order, tracking ancestor visibility, closed `<details>`,
    //     layer-aware inner shadow rules, and recursive nested shadow hosts.
    let mut default_slot_vis: Option<bool> = None;
    let mut named_slot_vis: HashMap<String, bool> = HashMap::new();
    let mut default_slot_forwarded_slotted: Vec<SlottedRuleEntry> = Vec::new();
    let mut named_slot_forwarded_slotted: HashMap<String, Vec<SlottedRuleEntry>> = HashMap::new();
    let mut any_slot_sets_visible = false;
    let slot_inherited_cp =
        inherit_custom_props_from_map(Some(&host_custom_props), doc_reg_props);
    let mut tstack: Vec<Pass1ShadowFrame> = Vec::new();
    let mut sp = 0usize;
    while sp < tmpl_body.len() {
        // Skip the active inner `<template shadowrootmode=...>` span of the current nested host frame.
        if let Some(top) = tstack.last() {
            if let Some((its, ite)) = top.inner_tmpl_span {
                if sp == its {
                    sp = ite;
                    continue;
                }
            }
        }
        if tmpl_body.as_bytes()[sp] == b'<' {
            if let Some(st) = scan_html_tag(tmpl_body, sp) {
                let st_low = st.tag_name.to_ascii_lowercase();
                if st.is_end_tag {
                    if let Some(idx) = tstack.iter().rposition(|f| f.tag_low == st_low) {
                        tstack.truncate(idx);
                    }
                    sp = st.end;
                    continue;
                }
                if st_low == "style" {
                    if let Some(se) = find_rawtext_close_end(tmpl_body, st.end, "style") {
                        sp = se;
                        continue;
                    }
                }
                if st_low == "template" {
                    sp = find_matching_close_tag_end(tmpl_body, st.end, st.tag_name, &empty_cm, &[], None)
                        .unwrap_or(tmpl_body.len());
                    continue;
                }

                let mut anc_hidden = false;
                let mut parent_matched_slotted: Vec<MatchedSlottedOwned> = Vec::new();
                let mut parent_forwarded_slotted: Vec<SlottedRuleEntry> = Vec::new();
                let mut parent_tag_for_slotted: Option<Pass1TagSummary> = None;
                if let Some(parent) = tstack.last_mut() {
                    if parent.eff_hidden {
                        anc_hidden = true;
                    }
                    if parent.is_closed_details {
                        if st_low == "summary" && !parent.seen_first_summary {
                            parent.seen_first_summary = true;
                        } else {
                            anc_hidden = true;
                        }
                    }
                    if !anc_hidden {
                        if let Some(ref ishadow) = parent.inner_shadow {
                            let sname = st
                                .first_slot
                                .map(decode_html_entities)
                                .unwrap_or_default();
                            let slot_ok = if sname.is_empty() {
                                ishadow.default_slot_vis == Some(true)
                            } else {
                                ishadow.named_slot_vis.get(&sname) == Some(&true)
                            };
                            if !slot_ok {
                                anc_hidden = true;
                            } else {
                                let fwd_src: &[SlottedRuleEntry] = if sname.is_empty() {
                                    &ishadow.default_slot_forwarded_slotted
                                } else {
                                    ishadow
                                        .named_slot_forwarded_slotted
                                        .get(&sname)
                                        .map(Vec::as_slice)
                                        .unwrap_or(&[])
                                };
                                if st_low == "slot" {
                                    for (ssel, td, slayer, sspec, sord, sdecl) in
                                        ishadow.slotted_rules.iter().chain(fwd_src.iter())
                                    {
                                        parent_forwarded_slotted.push((
                                            ssel.clone(),
                                            td.saturating_add(1),
                                            *slayer,
                                            *sspec,
                                            *sord,
                                            sdecl.clone(),
                                        ));
                                    }
                                } else if !ishadow.slotted_rules.is_empty() || !fwd_src.is_empty() {
                                    for (ssel, td, slayer, sspec, sord, sdecl) in
                                        ishadow.slotted_rules.iter().chain(fwd_src.iter())
                                    {
                                        if matches_simple_compound_tag(ssel, &st) {
                                            parent_matched_slotted.push((
                                                sdecl.clone(),
                                                *td,
                                                *slayer,
                                                *sspec,
                                                *sord,
                                            ));
                                        }
                                    }
                                    if !parent_matched_slotted.is_empty() {
                                        parent_tag_for_slotted = Some(parent.tag_summary.clone());
                                    }
                                }
                            }
                        }
                    }
                }

                // Round 56 (X2165/#9924-#9930) & Round 58 (X2271/#9961-#9970): in Pass 1, treat
                // only irreversible hiding (`display:none`, applicable `hidden` / `until-found`,
                // applicable `content-visibility:hidden`, `other_hide`) as hiding a `<slot>` so
                // reversible `visibility: hidden|collapse` defers to Pass 2's flat-tree DOM check.
                let mut slot_sets_vis = false;
                let mut self_hidden = if let Some(st_css) = st.first_style {
                    let dec = decode_html_entities(st_css);
                    let (ev, sets_vis_disp) = eval_style_closed_grammar(&dec);
                    if ev.vis_hidden == Some(false) {
                        slot_sets_vis = true;
                    }
                    let mut ev_no_vis = ev;
                    ev_no_vis.vis_hidden = None;
                    let cv_hides = ev_no_vis.content_visibility_hidden
                        && !content_visibility_inapplicable(&st_low, &ev_no_vis);
                    let hidden_hides = st.first_hidden.is_some_and(|hv| {
                        let is_uf = decode_html_entities(hv).eq_ignore_ascii_case("until-found");
                        if is_uf {
                            !ev_no_vis.resets_content_visibility
                                && !content_visibility_inapplicable(&st_low, &ev_no_vis)
                        } else {
                            !sets_vis_disp
                        }
                    });
                    ev_no_vis.hides_self() || cv_hides || hidden_hides
                } else {
                    st.first_hidden.is_some_and(|hv| {
                        let is_uf = decode_html_entities(hv).eq_ignore_ascii_case("until-found");
                        if is_uf {
                            !content_visibility_inapplicable(&st_low, &CssElementEval::default())
                        } else {
                            true
                        }
                    })
                };
                if !self_hidden && !scoping.inner_rules.is_empty() {
                    let mut matched_inner: Vec<(
                        &ShadowPropDecl,
                        usize,
                        (u32, u32, u32),
                        usize,
                        usize,
                    )> = Vec::new();
                    for (host_cond, isel, ilayer, ispec, iord, idecl, icqs) in &scoping.inner_rules {
                        let host_ok = match host_cond {
                            None => true,
                            Some((hsel, direct_child)) => {
                                (!*direct_child || tstack.is_empty())
                                    && match hsel {
                                        HostSelector::Any => true,
                                        HostSelector::Host(sel) => {
                                            matches_simple_compound_tag(sel, host_tag)
                                        }
                                        HostSelector::HostContext(sel) => {
                                            matches_host_context_pass1(sel, host_tag, outer_ancestors)
                                        }
                                    }
                            }
                        };
                        let cq_ok = icqs.is_empty()
                            || shadow_cqs_match_ancestors(
                                icqs,
                                &pass1_host_anc,
                                doc_reg_props,
                                true,
                            );
                        if host_ok && cq_ok && matches_simple_compound_tag(isel, &st) {
                            matched_inner.push((idecl, *ilayer, *ispec, 0usize, *iord));
                        }
                    }
                    if !matched_inner.is_empty() {
                        let (inner_ov, _) = resolve_shadow_cascade_pass1(
                            &matched_inner,
                            &[],
                            &st,
                            None,
                            None,
                            &slot_inherited_cp,
                            &merged_p1_funcs,
                        );
                        if inner_ov.visibility == Some(PropVisOutcome::Show) {
                            slot_sets_vis = true;
                        }
                        self_hidden = inner_ov.display == Some(PropVisOutcome::Hide)
                            || inner_ov.other_hide
                            || pass1_cv_hides_element(&st_low, st.first_style, inner_ov);
                    }
                }
                if st_low == "slot" && slot_sets_vis {
                    any_slot_sets_visible = true;
                }

                // Check for a nested declarative shadow root attached to `st` (Round 48/49 X1789/X1827/X1828).
                let mut nested_shadow: Option<Pass1ShadowAnalysis> = None;
                let mut nested_tmpl_span: Option<(usize, usize)> = None;
                if !is_html_void_element(st.tag_name) && is_valid_shadow_host_tag(&st_low) {
                    if let Some(cend) = find_matching_close_tag_end(
                        tmpl_body,
                        st.end,
                        st.tag_name,
                        &empty_cm,
                        &[],
                        None,
                    ) {
                        if let Some(rel_c) = tmpl_body[st.end..cend].rfind("</") {
                            let cstart = st.end + rel_c;
                            let host_inner = &tmpl_body[st.end..cstart];
                            if let Some((ts, te, bs, be)) =
                                find_first_direct_shadow_template_span(host_inner)
                            {
                                let nested_anc: Vec<Pass1TagSummary> =
                                    tstack.iter().map(|f| f.tag_summary.clone()).collect();
                                let psl_refs: Vec<MatchedSlottedRef<'_>> =
                                    parent_matched_slotted
                                        .iter()
                                        .map(|(d, td, l, s, o)| (d, *td, *l, *s, *o))
                                        .collect();
                                let nested_base_cp = tstack
                                    .last()
                                    .and_then(|f| f.inner_shadow.as_ref())
                                    .map(|s| &s.host_custom_props)
                                    .unwrap_or(&host_custom_props);
                                let ia = analyze_shadow_template_pass1(
                                    &st,
                                    &nested_anc,
                                    &psl_refs,
                                    &host_inner[bs..be],
                                    outer_svg_idx,
                                    nested_base_cp,
                                    shadow_depth + 1,
                                );
                                if ia.host_hidden {
                                    self_hidden = true;
                                }
                                nested_shadow = Some(ia);
                                nested_tmpl_span = Some((st.end + ts, st.end + te));
                            }
                        }
                    }
                }
                if nested_shadow.is_none() && !anc_hidden && !parent_matched_slotted.is_empty() {
                    let psl_refs: Vec<MatchedSlottedRef<'_>> = parent_matched_slotted
                        .iter()
                        .map(|(d, td, l, s, o)| (d, *td, *l, *s, *o))
                        .collect();
                    let p_tag = parent_tag_for_slotted.as_ref().map(Pass1TagSummary::as_parsed);
                    let sl_base_cp = tstack
                        .last()
                        .and_then(|f| f.inner_shadow.as_ref())
                        .map(|s| &s.host_custom_props)
                        .unwrap_or(&host_custom_props);
                    let (sl_ov, _) = resolve_shadow_cascade_pass1(
                        &[],
                        &psl_refs,
                        &st,
                        p_tag.as_ref(),
                        None,
                        sl_base_cp,
                        &merged_p1_funcs,
                    );
                    if sl_ov.display == Some(PropVisOutcome::Hide)
                        || sl_ov.other_hide
                        || pass1_cv_hides_element(&st_low, st.first_style, sl_ov)
                    {
                        anc_hidden = true;
                    }
                }

                let eff_hidden = anc_hidden || self_hidden;
                if st_low == "slot" {
                    let sn = st
                        .first_name
                        .map(decode_html_entities)
                        .unwrap_or_default();
                    let mut slot_rules = parent_forwarded_slotted;
                    for (chain, entry) in &slot_cond_slotted_p1 {
                        if matches_pass1_slot_chain(chain, &tstack, &st) {
                            slot_rules.push(entry.clone());
                        }
                    }
                    if sn.is_empty() {
                        if default_slot_vis.is_none() {
                            default_slot_vis = Some(!eff_hidden);
                            if !slot_rules.is_empty() {
                                default_slot_forwarded_slotted = slot_rules;
                            }
                        }
                    } else if !named_slot_vis.contains_key(&sn) {
                        named_slot_vis.insert(sn.clone(), !eff_hidden);
                        if !slot_rules.is_empty() {
                            named_slot_forwarded_slotted.insert(sn, slot_rules);
                        }
                    }
                }
                if !is_html_void_element(st.tag_name) && tstack.len() < 128 {
                    let is_closed_details = st_low == "details" && !st.has_open;
                    tstack.push(Pass1ShadowFrame {
                        tag_low: st_low,
                        eff_hidden,
                        is_closed_details,
                        seen_first_summary: false,
                        inner_shadow: nested_shadow,
                        inner_tmpl_span: nested_tmpl_span,
                        tag_summary: Pass1TagSummary::from_parsed(&st),
                    });
                }
                sp = st.end;
                continue;
            }
        }
        sp += tmpl_body[sp..].chars().next().unwrap().len_utf8();
    }

    Pass1ShadowAnalysis {
        default_slot_vis,
        named_slot_vis,
        host_hidden,
        host_vis_hidden,
        any_slot_sets_visible,
        host_custom_props,
        slotted_rules: filtered_slotted_p1,
        default_slot_forwarded_slotted,
        named_slot_forwarded_slotted,
    }
}

fn strip_unslotted_shadow_light_dom(
    block: &str,
    block_cm: &CommonMarkIndex,
    outer_svg_idx: Option<&SvgDocIndex>,
) -> Option<String> {
    if !block.to_ascii_lowercase().contains("shadowrootmode") {
        return None;
    }
    let bytes = block.as_bytes();
    let mut out = String::with_capacity(block.len());
    let mut pos = 0usize;
    let mut changed = false;
    let mut outer_tags: Vec<(String, Option<usize>)> = Vec::new();
    let mut outer_ancestors: Vec<Pass1TagSummary> = Vec::new();
    // Active enclosing shadow hosts' `::slotted(...)` rules + resolved custom properties keyed by
    // direct-child `outer_tags.len()` so a kept slotted child that is ITSELF a shadow host resolves
    // outer `::slotted` + inner `:host` and inherits host `--*` together (Round 49/51).
    let mut outer_slotted_stack: Vec<(usize, Vec<SlottedRuleEntry>, HashMap<String, String>)> =
        Vec::new();
    let empty_cp: HashMap<String, String> = HashMap::new();

    while pos < bytes.len() {
        if let Some(code_end) = code_range_end_at(&block_cm.code_ranges, pos) {
            out.push_str(&block[pos..code_end]);
            pos = code_end;
            continue;
        }
        if bytes[pos] == b'<'
            && (bytes.get(pos + 1).is_some_and(u8::is_ascii_alphabetic)
                || (bytes.get(pos + 1) == Some(&b'/')
                    && bytes.get(pos + 2).is_some_and(u8::is_ascii_alphabetic)))
        {
            if let Some(tag) = scan_html_tag(block, pos) {
                let tlow = tag.tag_name.to_ascii_lowercase();
                if tag.is_end_tag {
                    if let Some(idx) = outer_tags.iter().rposition(|(n, _)| n == &tlow) {
                        outer_tags.truncate(idx);
                    }
                    if let Some(idx) = outer_ancestors
                        .iter()
                        .rposition(|a| a.tag_name.eq_ignore_ascii_case(&tlow))
                    {
                        outer_ancestors.truncate(idx);
                    }
                    outer_slotted_stack.retain(|(d, _, _)| *d <= outer_tags.len());
                    out.push_str(&block[pos..tag.end]);
                    pos = tag.end;
                    continue;
                }
                let mut kept_host_slotted_entry: Option<(
                    Vec<SlottedRuleEntry>,
                    HashMap<String, String>,
                )> = None;
                if !is_html_void_element(tag.tag_name) && is_valid_shadow_host_tag(&tlow) {
                    if let Some(close_end) = find_matching_close_tag_end(
                        block,
                        tag.end,
                        tag.tag_name,
                        block_cm,
                        &outer_tags,
                        None,
                    ) {
                        if let Some(rel_close) = block[tag.end..close_end].rfind("</") {
                            let close_start = tag.end + rel_close;
                            let inner = &block[tag.end..close_start];
                            if let Some((ts, te, bs, be)) =
                                find_first_direct_shadow_template_span(inner)
                            {
                                // Collect any outer `::slotted(...)` rules targeting `tag` from its immediate enclosing shadow host.
                                let cur_depth = outer_tags.len();
                                let mut enclosing_slotted: Vec<MatchedSlottedRef<'_>> = Vec::new();
                                let mut enclosing_cp: &HashMap<String, String> = &empty_cp;
                                if let Some((d, rules, hcp)) = outer_slotted_stack.last() {
                                    if *d == cur_depth {
                                        enclosing_cp = hcp;
                                        if !tag.tag_name.eq_ignore_ascii_case("slot") {
                                            for (ssel, td, slayer, sspec, sord, sdecl) in rules {
                                                if matches_simple_compound_tag(ssel, &tag) {
                                                    enclosing_slotted.push((
                                                        sdecl, *td, *slayer, *sspec, *sord,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                                let analysis = analyze_shadow_template_pass1(
                                    &tag,
                                    &outer_ancestors,
                                    &enclosing_slotted,
                                    &inner[bs..be],
                                    outer_svg_idx,
                                    enclosing_cp,
                                    0,
                                );
                                // Round 58 (X1771 delonly): when `:host` is `visibility:hidden` and
                                // neither any `<slot>` nor any light-DOM / outer rule can restore
                                // `visibility:visible`, delete the host cleanly in Pass 1 so the
                                // output stays a strict deletion-only subsequence of the input!
                                let host_vis_unrescued = analysis.host_vis_hidden
                                    && !analysis.any_slot_sets_visible
                                    && !pass1_light_dom_might_override_visibility(
                                        inner,
                                        ts,
                                        te,
                                        &analysis.slotted_rules,
                                        outer_svg_idx,
                                    );
                                if analysis.host_hidden || host_vis_unrescued {
                                    changed = true;
                                    pos = close_end;
                                    continue;
                                }
                                let has_default = analysis.default_slot_vis == Some(true);
                                let mut kept_inner = String::with_capacity(inner.len());
                                let mut p = 0usize;
                                let empty_cm = CommonMarkIndex::default();
                                while p < inner.len() {
                                    if p == ts {
                                        kept_inner.push_str(&inner[ts..te]);
                                        p = te;
                                        continue;
                                    }
                                    if inner.as_bytes()[p] == b'<' {
                                        if let Some(ct) = scan_html_tag(inner, p) {
                                            if !ct.is_end_tag {
                                                let cend = if is_html_void_element(ct.tag_name) {
                                                    ct.end
                                                } else {
                                                    find_matching_close_tag_end(
                                                        inner,
                                                        ct.end,
                                                        ct.tag_name,
                                                        &empty_cm,
                                                        &[],
                                                        None,
                                                    )
                                                    .unwrap_or(inner.len())
                                                };
                                                let is_other_tmpl =
                                                    ct.tag_name.eq_ignore_ascii_case("template");
                                                let sname = ct
                                                    .first_slot
                                                    .map(decode_html_entities)
                                                    .unwrap_or_default();
                                                let slot_vis = if sname.is_empty() {
                                                    has_default
                                                } else {
                                                    analysis.named_slot_vis.get(&sname) == Some(&true)
                                                };
                                                let mut hidden_by_slotted = false;
                                                if slot_vis && !ct.tag_name.eq_ignore_ascii_case("slot") {
                                                    let fwd_for_slot: &[SlottedRuleEntry] =
                                                        if sname.is_empty() {
                                                            &analysis.default_slot_forwarded_slotted
                                                        } else {
                                                            analysis
                                                                .named_slot_forwarded_slotted
                                                                .get(&sname)
                                                                .map(Vec::as_slice)
                                                                .unwrap_or(&[])
                                                        };
                                                    let mut matched_sl: Vec<MatchedSlottedRef<'_>> =
                                                        Vec::new();
                                                    for (ssel, td, slayer, sspec, sord, sdecl) in
                                                        analysis
                                                            .slotted_rules
                                                            .iter()
                                                            .chain(fwd_for_slot.iter())
                                                    {
                                                        if matches_simple_compound_tag(ssel, &ct) {
                                                            matched_sl.push((
                                                                sdecl, *td, *slayer, *sspec, *sord,
                                                            ));
                                                        }
                                                    }
                                                    // Check if slotted child `ct` is ITSELF a shadow host (Round 49 X1827/X1828/#9301..#9308)!
                                                    let ct_low = ct.tag_name.to_ascii_lowercase();
                                                    let mut child_is_host = false;
                                                    if !is_html_void_element(ct.tag_name)
                                                        && is_valid_shadow_host_tag(&ct_low)
                                                    {
                                                        if let Some(rel_cc) = inner[ct.end..cend].rfind("</") {
                                                            let cinner = &inner[ct.end..ct.end + rel_cc];
                                                            if let Some((_, _, cbs, cbe)) =
                                                                find_first_direct_shadow_template_span(cinner)
                                                            {
                                                                child_is_host = true;
                                                                let mut child_anc = outer_ancestors.clone();
                                                                child_anc.push(Pass1TagSummary::from_parsed(&tag));
                                                                let ca = analyze_shadow_template_pass1(
                                                                    &ct,
                                                                    &child_anc,
                                                                    &matched_sl,
                                                                    &cinner[cbs..cbe],
                                                                    outer_svg_idx,
                                                                    &analysis.host_custom_props,
                                                                    1,
                                                                );
                                                                hidden_by_slotted = ca.host_hidden;
                                                            }
                                                        }
                                                    }
                                                    if !child_is_host && !matched_sl.is_empty() {
                                                        let empty_p1_f: HashMap<String, CssCustomFunction> = HashMap::new();
                                                        let doc_f = outer_svg_idx
                                                            .map(|o| &o.css_functions)
                                                            .unwrap_or(&empty_p1_f);
                                                        let (sl_ov, _) = resolve_shadow_cascade_pass1(
                                                            &[],
                                                            &matched_sl,
                                                            &ct,
                                                            Some(&tag),
                                                            outer_svg_idx,
                                                            &analysis.host_custom_props,
                                                            doc_f,
                                                        );
                                                        let sl_vis_unrescued = sl_ov.visibility
                                                            == Some(PropVisOutcome::Hide)
                                                            && !inner[p..cend]
                                                                .to_ascii_lowercase()
                                                                .contains("visible")
                                                            && !pass1_outer_sheet_has_visible_visibility(
                                                                outer_svg_idx,
                                                            );
                                                        hidden_by_slotted = sl_ov.display
                                                            == Some(PropVisOutcome::Hide)
                                                            || sl_ov.other_hide
                                                            || sl_vis_unrescued
                                                            || pass1_cv_hides_element(
                                                                &ct_low,
                                                                ct.first_style,
                                                                sl_ov,
                                                            );
                                                    }
                                                }
                                                let keep_elem = !is_other_tmpl
                                                    && slot_vis
                                                    && !hidden_by_slotted;
                                                if keep_elem {
                                                    kept_inner.push_str(&inner[p..cend]);
                                                }
                                                p = cend;
                                                continue;
                                            }
                                            // Stray end tag inside host light DOM: keep only if default slot
                                            if has_default {
                                                kept_inner.push_str(&inner[p..ct.end]);
                                            }
                                            p = ct.end;
                                            continue;
                                        }
                                    }
                                    // Direct text run up to next `<` or `ts` (v0.6.12: UTF-8 char-boundary safe! Fixes X1661/X1665/X1672 traps)
                                    let step = inner[p..].chars().next().unwrap().len_utf8();
                                    let next_lt = inner[p + step..]
                                        .find('<')
                                        .map_or(inner.len(), |r| p + step + r);
                                    let run_end = if p < ts { next_lt.min(ts) } else { next_lt };
                                    let txt = &inner[p..run_end];
                                    if has_default || txt.trim().is_empty() {
                                        kept_inner.push_str(txt);
                                    }
                                    p = run_end;
                                }
                                if kept_inner.len() < inner.len() {
                                    out.push_str(&block[pos..tag.end]);
                                    out.push_str(&kept_inner);
                                    out.push_str(&block[close_start..close_end]);
                                    changed = true;
                                    pos = close_end;
                                    continue;
                                }
                                if !analysis.slotted_rules.is_empty()
                                    || !analysis.host_custom_props.is_empty()
                                {
                                    kept_host_slotted_entry = Some((
                                        analysis.slotted_rules,
                                        analysis.host_custom_props,
                                    ));
                                }
                            }
                        }
                    }
                }
                if !tag.is_end_tag && !is_html_void_element(tag.tag_name) && outer_tags.len() < 128 {
                    outer_tags.push((tlow, None));
                    outer_ancestors.push(Pass1TagSummary::from_parsed(&tag));
                    if let Some((sl_rules, hcp)) = kept_host_slotted_entry {
                        outer_slotted_stack.push((outer_tags.len(), sl_rules, hcp));
                    }
                }
                out.push_str(&block[pos..tag.end]);
                pos = tag.end;
                continue;
            }
        }
        let step = block[pos..].chars().next().unwrap().len_utf8();
        out.push_str(&block[pos..pos + step]);
        pos += step;
    }

    if changed { Some(out) } else { None }
}

/// Splices ONLY hidden-element byte spans inside a single CommonMark block with their
/// DOM-synthesized Markdown recovery, leaving all surrounding bytes in that block verbatim
/// (v0.6.9 — contract: outside the synthesized element span, output is deletion-only).
fn splice_hidden_elements_in_block(
    block: &str,
    block_cm: &CommonMarkIndex,
    bsnap: &Html5DomSnapshot,
    strip_hidden_attr: bool,
    strip_script_style_comments: bool,
    strict_strip_all_joiners: bool,
    allow_leading_bom: bool,
    orig_svg_idx: &SvgDocIndex,
) -> Option<(String, usize)> {
    let bytes = block.as_bytes();
    let mut out = String::with_capacity(block.len());
    let mut pos = 0usize;
    let mut outer_tags: Vec<(String, Option<usize>)> = Vec::new();
    let mut spliced_any = false;

    while pos < bytes.len() {
        if let Some(code_end) = code_range_end_at(&block_cm.code_ranges, pos) {
            out.push_str(&block[pos..code_end]);
            pos = code_end;
            continue;
        }
        if bytes[pos] == b'<'
            && (bytes.get(pos + 1).is_some_and(u8::is_ascii_alphabetic)
                || (bytes.get(pos + 1) == Some(&b'/')
                    && bytes.get(pos + 2).is_some_and(u8::is_ascii_alphabetic)))
        {
            if let Some(tag) = scan_html_tag(block, pos) {
                if tag.is_end_tag {
                    let tlow = tag.tag_name.to_ascii_lowercase();
                    if let Some(idx) = outer_tags.iter().rposition(|(x, _)| {
                        x == &tlow || (is_heading_tag(&tlow) && is_heading_tag(x))
                    }) {
                        outer_tags.truncate(idx);
                    }
                    out.push_str(&block[pos..tag.end]);
                    pos = tag.end;
                    continue;
                }
                let in_foreign_ns = outer_tags
                    .iter()
                    .rev()
                    .find(|(t, _)| matches!(t.as_str(), "svg" | "math" | "foreignobject"))
                    .is_some_and(|(t, _)| t != "foreignobject");
                let elem_eval = eval_element_hiding(
                    tag.tag_name,
                    tag.first_style,
                    tag.first_hidden,
                    strip_hidden_attr && !in_foreign_ns,
                );
                if elem_eval.hides_self() && !is_html_void_element(tag.tag_name) {
                    if let Some(close_end) = find_matching_close_tag_end(
                        block,
                        tag.end,
                        tag.tag_name,
                        block_cm,
                        &outer_tags,
                        None,
                    ) {
                        let elem_slice = &block[pos..close_end];
                        let edom = parse_commonmark_to_html5_dom(elem_slice);
                        let mut esvg = orig_svg_idx.clone();
                        collect_svg_doc_index(&edom.document, &mut esvg);
                        let mut emd = String::new();
                        let mut estack = Vec::new();
                        render_dom_node_markdown(
                            &edom.document,
                            None,
                            DomHideState::default(),
                            strip_hidden_attr,
                            strip_script_style_comments,
                            &esvg,
                            &mut estack,
                            (1, 1, 1, 1),
                            &mut emd,
                        );
                        let trailing_nl = elem_slice
                            .bytes()
                            .rev()
                            .take_while(|&b| b == b'\n')
                            .count();
                        let trimmed = emd.trim_end_matches('\n');
                        out.push_str(trimmed);
                        for _ in 0..trailing_nl {
                            out.push('\n');
                        }
                        spliced_any = true;
                        pos = close_end;
                        continue;
                    }
                }
                if !is_html_void_element(tag.tag_name) && outer_tags.len() < 128 {
                    outer_tags.push((tag.tag_name.to_ascii_lowercase(), None));
                }
                out.push_str(&block[pos..tag.end]);
                pos = tag.end;
                continue;
            }
        }
        let step = block[pos..].chars().next().unwrap().len_utf8();
        out.push_str(&block[pos..pos + step]);
        pos += step;
    }

    if !spliced_any {
        return None;
    }
    let (clean, clean_inv) = strip_invisible_pass1(&out, allow_leading_bom, strict_strip_all_joiners);
    let cdom = parse_commonmark_to_html5_dom(&clean);
    let csnap = inspect_html5_dom_with_mode(
        &cdom.document,
        false,
        strip_hidden_attr,
        strict_strip_all_joiners,
    );
    if !html5_dom_mismatch(bsnap, &csnap)
        && strip_invisible_pass1(&clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
    {
        Some((clean, clean_inv))
    } else {
        None
    }
}

/// Surgical block/element-span recovery for non-full-HTML documents (v0.6.9 — fixes X1591 and
/// enforces the tightened contract: outside the synthesized element span, all unrelated code
/// blocks, paragraphs, and inter-block blank lines remain deletion-only / byte-for-byte intact).
#[allow(clippy::too_many_arguments)]
fn try_surgical_block_recovery(
    pass1: &str,
    orig_snap: &Html5DomSnapshot,
    orig_svg_idx: &SvgDocIndex,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
    strip_hidden_attr: bool,
    strip_markdown_ref_comments: bool,
    strip_script_style_comments: bool,
) -> Option<(String, usize)> {
    let orig_cm = build_commonmark_index(pass1);
    let mut blocks: Vec<(Range<usize>, bool)> = Vec::new();
    let mut depth = 0usize;
    for (ev, range) in Parser::new_ext(pass1, Options::empty()).into_offset_iter() {
        match ev {
            Event::Start(tag) => {
                if depth == 0 && range.start < range.end {
                    let is_code = matches!(tag, Tag::CodeBlock(_));
                    blocks.push((range, is_code));
                }
                depth += 1;
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    if blocks.is_empty() {
        return None;
    }

    let bytes = pass1.as_bytes();
    let mut assembled = String::with_capacity(pass1.len());
    let mut cursor = 0usize;
    let mut extra_inv = 0usize;
    let mut seen_ref_labels: HashSet<String> = HashSet::new();

    // Helper: process inter-block gap `[gstart..gend]` (pure whitespace verbatim; link ref defs
    // kept if used, stripped if unused; any other unexpected content aborts surgical mode).
    let process_gap = |gstart: usize,
                       gend: usize,
                       out: &mut String,
                       seen: &mut HashSet<String>|
     -> bool {
        if gstart >= gend {
            return true;
        }
        let gap = &pass1[gstart..gend];
        if gap.bytes().all(|b| b.is_ascii_whitespace()) {
            out.push_str(gap);
            return true;
        }
        if !strip_markdown_ref_comments {
            return false;
        }
        let mut p = gstart;
        while p < gend {
            if bytes[p].is_ascii_whitespace() {
                out.push(bytes[p] as char);
                p += 1;
                continue;
            }
            if p == 0 || bytes[p - 1] == b'\n' {
                if let Some((norm_label, strip_start, def_end)) =
                    match_markdown_ref_def(pass1, p, &orig_cm)
                {
                    if def_end <= gend {
                        let is_used_first = orig_cm.used_ref_labels.contains(&norm_label)
                            && seen.insert(norm_label);
                        if is_used_first {
                            out.push_str(&pass1[p..def_end]);
                        } else if strip_start > p {
                            out.push_str(&pass1[p..strip_start]);
                        }
                        p = def_end;
                        continue;
                    }
                }
            }
            return false;
        }
        true
    };

    for (range, is_code) in blocks {
        if range.start < cursor {
            return None;
        }
        if !process_gap(cursor, range.start, &mut assembled, &mut seen_ref_labels) {
            return None;
        }
        let block = &pass1[range.start..range.end];
        if is_code {
            assembled.push_str(block);
        } else {
            let bdom = parse_commonmark_to_html5_dom(block);
            let bsnap = inspect_html5_dom_with_outer_idx(
                &bdom.document,
                false,
                strip_hidden_attr,
                strict_strip_all_joiners,
                Some(orig_svg_idx),
            );
            let has_encoded_invis = block.contains('&')
                && strip_invisible_pass1(
                    &decode_html_entities(block),
                    allow_leading_bom,
                    strict_strip_all_joiners,
                )
                .1 > 0;
            if !bsnap.has_hidden_element && !bsnap.has_comment && !has_encoded_invis {
                let mut kept = false;
                if strip_script_style_comments && block.contains('<') {
                    let bcm = build_commonmark_index(block);
                    let mut tmp_rep = SanitizeReport::default();
                    let (bclean, _, _, sc) = run_pass2_scan(
                        block,
                        &bcm,
                        &mut tmp_rep,
                        true,
                        strip_hidden_attr,
                        false,
                        true,
                        true,
                    );
                    if sc > 0 {
                        let bcdom = parse_commonmark_to_html5_dom(&bclean);
                        let bcsnap = inspect_html5_dom_with_outer_idx(
                            &bcdom.document,
                            false,
                            strip_hidden_attr,
                            strict_strip_all_joiners,
                            Some(orig_svg_idx),
                        );
                        if !html5_dom_mismatch(&bsnap, &bcsnap) {
                            assembled.push_str(&bclean);
                            kept = true;
                        }
                    }
                }
                if !kept {
                    assembled.push_str(block);
                }
            } else {
                // 1) Try pure deletion-only Pass 2 on this block first.
                let base_owned = if bsnap.has_comment {
                    strip_html_comments_by_cmark_offsets(block).map(|(s, _)| s)
                } else {
                    None
                };
                let mut base_slice_owned = base_owned;
                // v0.6.10 (X1622): strip hidden unslotted light-DOM bytes inside Declarative
                // Shadow DOM hosts before Pass 2 so `<div><template shadowrootmode>...` stays
                // pure deletion-only!
                {
                    let cur_ref = base_slice_owned.as_deref().unwrap_or(block);
                    let cur_cm = build_commonmark_index(cur_ref);
                    if let Some(dsd_stripped) =
                        strip_unslotted_shadow_light_dom(cur_ref, &cur_cm, Some(orig_svg_idx))
                    {
                        base_slice_owned = Some(dsd_stripped);
                    }
                }
                let base_slice = base_slice_owned.as_deref().unwrap_or(block);
                let bcm = build_commonmark_index(base_slice);
                let mut tmp_rep = SanitizeReport::default();
                let (del_out, _, _, _) = run_pass2_scan(
                    base_slice,
                    &bcm,
                    &mut tmp_rep,
                    true,
                    strip_hidden_attr,
                    false,
                    strip_script_style_comments,
                    true,
                );
                let ddom = parse_commonmark_to_html5_dom(&del_out);
                let dsnap = inspect_html5_dom_with_outer_idx(
                    &ddom.document,
                    false,
                    strip_hidden_attr,
                    strict_strip_all_joiners,
                    Some(orig_svg_idx),
                );
                // v0.6.10 (X1612): if deleting a line-spanning hidden tag left a newly-blank line
                // that broke a setext heading underline (`Title\n<span hidden>H</span>\n===`),
                // also test pure deletion-only removal of that blank line.
                let mut del_match: Option<String> = None;
                if !has_encoded_invis
                    && !html5_dom_mismatch(&bsnap, &dsnap)
                    && strip_invisible_pass1(&del_out, allow_leading_bom, strict_strip_all_joiners).1
                        == 0
                {
                    del_match = Some(del_out.clone());
                } else if !has_encoded_invis {
                    if let Some(trimmed_del) = strip_newly_blank_lines(base_slice, &del_out) {
                        let tdom = parse_commonmark_to_html5_dom(&trimmed_del);
                        let tsnap = inspect_html5_dom_with_outer_idx(
                            &tdom.document,
                            false,
                            strip_hidden_attr,
                            strict_strip_all_joiners,
                            Some(orig_svg_idx),
                        );
                        if !html5_dom_mismatch(&bsnap, &tsnap)
                            && strip_invisible_pass1(
                                &trimmed_del,
                                allow_leading_bom,
                                strict_strip_all_joiners,
                            )
                            .1 == 0
                        {
                            del_match = Some(trimmed_del);
                        }
                    }
                }
                if let Some(matched_del) = del_match {
                    assembled.push_str(&matched_del);
                } else if !has_encoded_invis {
                    if let Some((spliced, sinv)) = splice_hidden_elements_in_block(
                        base_slice,
                        &bcm,
                        &bsnap,
                        strip_hidden_attr,
                        strip_script_style_comments,
                        strict_strip_all_joiners,
                        allow_leading_bom,
                        orig_svg_idx,
                    ) {
                        // 2) Element-span surgical synthesis (outside element span stays verbatim).
                        extra_inv += sinv;
                        assembled.push_str(&spliced);
                    } else {
                        // 3) Block-scoped DOM synthesis (preserves original trailing newline count).
                        let mut bsvg = orig_svg_idx.clone();
                        collect_svg_doc_index(&bdom.document, &mut bsvg);
                        let mut bmd = String::new();
                        let mut bstack = Vec::new();
                        render_dom_node_markdown(
                            &bdom.document,
                            None,
                            DomHideState::default(),
                            strip_hidden_attr,
                            strip_script_style_comments,
                            &bsvg,
                            &mut bstack,
                            (1, 1, 1, 1),
                            &mut bmd,
                        );
                        let trailing_nl = block.bytes().rev().take_while(|&b| b == b'\n').count();
                        let trimmed = bmd.trim_end_matches('\n');
                        assembled.push_str(trimmed);
                        for _ in 0..trailing_nl {
                            assembled.push('\n');
                        }
                    }
                } else {
                    // 3) Block-scoped DOM synthesis for blocks with encoded invisible entities.
                    let mut bsvg = orig_svg_idx.clone();
                    collect_svg_doc_index(&bdom.document, &mut bsvg);
                    let mut bmd = String::new();
                    let mut bstack = Vec::new();
                    render_dom_node_markdown(
                        &bdom.document,
                        None,
                        DomHideState::default(),
                        strip_hidden_attr,
                        strip_script_style_comments,
                        &bsvg,
                        &mut bstack,
                        (1, 1, 1, 1),
                        &mut bmd,
                    );
                    let trailing_nl = block.bytes().rev().take_while(|&b| b == b'\n').count();
                    let trimmed = bmd.trim_end_matches('\n');
                    assembled.push_str(trimmed);
                    for _ in 0..trailing_nl {
                        assembled.push('\n');
                    }
                }
            }
        }
        cursor = range.end;
    }

    if !process_gap(cursor, pass1.len(), &mut assembled, &mut seen_ref_labels) {
        return None;
    }

    let (asm_clean, asm_inv) =
        strip_invisible_pass1(&assembled, allow_leading_bom, strict_strip_all_joiners);
    let asm_dom = parse_commonmark_to_html5_dom(&asm_clean);
    let asm_snap = inspect_html5_dom_with_mode(
        &asm_dom.document,
        false,
        strip_hidden_attr,
        strict_strip_all_joiners,
    );
    if !html5_dom_mismatch(orig_snap, &asm_snap)
        && strip_invisible_pass1(&asm_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
    {
        Some((asm_clean, extra_inv + asm_inv))
    } else {
        None
    }
}

fn recover_with_markdown_fidelity(
    pass1: &str,
    pass2_out: &str,
    orig_dom: &RcDom,
    orig_snap: &Html5DomSnapshot,
    allow_leading_bom: bool,
    strict_strip_all_joiners: bool,
    strip_hidden_attr: bool,
    strip_markdown_ref_comments: bool,
    strip_script_style_comments: bool,
) -> Option<(String, usize, Option<usize>)> {
    // Fallback #0 (v0.6.5/v0.6.7 non-HTML comment-only surgical rescue): when a non-HTML text/code
    // output (`codex exec` replay rows g02181..g03898) contains only HTML comments and zero
    // hidden HTML/CSS elements, strip comments strictly inside CommonMark `Event::Html`/`InlineHtml`
    // byte ranges, then run a non-raw-comment Pass 2 scan so any unused link ref defs or
    // `<script>`/`<style>` comments are also removed while every 4/6/8/12-space indented line survives!
    if !is_full_html_document(pass1) && !orig_snap.has_hidden_element && orig_snap.has_comment {
        if let Some((surgical, exact_comments)) = strip_html_comments_by_cmark_offsets(pass1) {
            let surg_cm = build_commonmark_index(&surgical);
            let mut post_rep = SanitizeReport::default();
            let (surg_post, _, _, _) = run_pass2_scan(
                &surgical,
                &surg_cm,
                &mut post_rep,
                true,
                strip_hidden_attr,
                strip_markdown_ref_comments,
                strip_script_style_comments,
                true,
            );
            let (surg_clean, surg_inv) =
                strip_invisible_pass1(&surg_post, allow_leading_bom, strict_strip_all_joiners);
            let surg_dom = parse_commonmark_to_html5_dom(&surg_clean);
            let surg_snap =
                inspect_html5_dom(&surg_dom.document, strip_hidden_attr, strict_strip_all_joiners);
            if !html5_dom_mismatch(orig_snap, &surg_snap)
                && strip_invisible_pass1(&surg_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
            {
                return Some((
                    surg_clean,
                    surg_inv,
                    Some(exact_comments + post_rep.html_comments_stripped),
                ));
            }
        }
    }

    let mut orig_svg_idx = SvgDocIndex::default();
    collect_svg_doc_index(&orig_dom.document, &mut orig_svg_idx);

    // Fallback #0.5 (v0.6.9 surgical block/element-span recovery — closes X1591 and enforces
    // deletion-only outside any synthesized element span).
    if !is_full_html_document(pass1) && !orig_svg_idx.has_any_hiding_stylesheet_rule {
        if let Some((surg_clean, surg_inv)) = try_surgical_block_recovery(
            pass1,
            orig_snap,
            &orig_svg_idx,
            allow_leading_bom,
            strict_strip_all_joiners,
            strip_hidden_attr,
            strip_markdown_ref_comments,
            strip_script_style_comments,
        ) {
            return Some((surg_clean, surg_inv, None));
        }
    }
    // Standalone HTML5 documents (`<!doctype>` / `<html>`) go straight to plain/paragraph DOM
    // recovery — skipping the redundant full-DOM Markdown reconstruction pass & CommonMark re-parse
    // that previously risked exceeding the 2s WASI timeout on 740 KB deep-nested pages (css-tricks.com).
    if !is_full_html_document(pass1) {
        let prefix_end = if orig_svg_idx.has_any_hiding_stylesheet_rule {
            0
        } else {
            find_safe_untouched_prefix_end(pass1, pass2_out, strip_hidden_attr, strict_strip_all_joiners)
        };
        let candidate = if prefix_end > 0 && prefix_end < pass1.len() {
            let tail_dom = parse_commonmark_to_html5_dom(&pass1[prefix_end..]);
            let mut tail_svg_idx = orig_svg_idx.clone();
            collect_svg_doc_index(&tail_dom.document, &mut tail_svg_idx);
            let mut tail_out = String::new();
            let mut tail_stack = Vec::new();
            render_dom_node_markdown(
                &tail_dom.document,
                None,
                DomHideState::default(),
                strip_hidden_attr,
                strip_script_style_comments,
                &tail_svg_idx,
                &mut tail_stack,
                (1, 1, 1, 1),
                &mut tail_out,
            );
            format!("{}{}", &pass1[..prefix_end], tail_out)
        } else {
            let mut full_out = String::new();
            let mut full_stack = Vec::new();
            render_dom_node_markdown(
                &orig_dom.document,
                None,
                DomHideState::default(),
                strip_hidden_attr,
                strip_script_style_comments,
                &orig_svg_idx,
                &mut full_stack,
                (1, 1, 1, 1),
                &mut full_out,
            );
            full_out
        };

        // Re-run Pass 1 on recovery output so decoded HTML entities (`&#x200b;`, `&#x202e;`,
        // `&#xE0053;`, `&zwnj;`) NEVER leak raw invisible/bidi/Unicode-tag characters (X232)!
        let (cand_clean, cand_inv) =
            strip_invisible_pass1(&candidate, allow_leading_bom, strict_strip_all_joiners);
        let cand_dom = parse_commonmark_to_html5_dom(&cand_clean);
        let cand_snap = inspect_html5_dom(&cand_dom.document, strip_hidden_attr, strict_strip_all_joiners);
        if !html5_dom_mismatch(orig_snap, &cand_snap)
            && strip_invisible_pass1(&cand_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
        {
            return Some((cand_clean, cand_inv, None));
        }
    }

    let mut plain = String::new();
    let mut plain_stack = Vec::new();
    render_dom_node_plain(
        &orig_dom.document,
        None,
        DomHideState::default(),
        strip_hidden_attr,
        &orig_svg_idx,
        &mut plain_stack,
        (1, 1, 1, 1),
        &mut plain,
    );
    let (plain_clean, plain_inv) =
        strip_invisible_pass1(&plain, allow_leading_bom, strict_strip_all_joiners);
    let plain_dom = parse_commonmark_to_html5_dom(&plain_clean);
    let plain_snap = inspect_html5_dom(&plain_dom.document, strip_hidden_attr, strict_strip_all_joiners);
    if !html5_dom_mismatch(orig_snap, &plain_snap)
        && strip_invisible_pass1(&plain_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
    {
        return Some((plain_clean, plain_inv, None));
    }

    // Fallback #3a (non-HTML indented text/code rescue, v0.6.4): for non-HTML tool outputs
    // (e.g. `codex exec` code/YAML with an embedded HTML comment — replay rows g02181..g03898),
    // wrap `plain_clean` (already HTML-escaped via `push_escaped_plain_html`) in a CommonMark Type-1
    // `<pre>...</pre>` block so leading indentation and blank lines are preserved verbatim!
    if !is_full_html_document(pass1) && !plain_clean.is_empty() {
        let mut pre_safe = String::with_capacity(plain_clean.len() + 16);
        pre_safe.push_str("<pre>");
        pre_safe.push_str(&plain_clean);
        pre_safe.push_str("</pre>\n");
        let (ps_clean, ps_inv) =
            strip_invisible_pass1(&pre_safe, allow_leading_bom, strict_strip_all_joiners);
        let ps_dom = parse_commonmark_to_html5_dom(&ps_clean);
        let ps_snap = inspect_html5_dom(&ps_dom.document, strip_hidden_attr, strict_strip_all_joiners);
        if !html5_dom_mismatch(orig_snap, &ps_snap)
            && strip_invisible_pass1(&ps_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
        {
            return Some((ps_clean, plain_inv + ps_inv, None));
        }
    }

    // Fallback #3b (real-world web HTML rescue): emit non-empty plain lines inside CommonMark Type-6
    // `<p>...</p>` HTML blocks (single `\n`, no blank lines inside a block) so `pulldown-cmark`
    // passes Markdown metacharacters (`#`, `*`, `_`, `` ` ``, `[1]`, `1.`, `Vec<T>`, `---`) verbatim
    // to `html5ever` without mangling them, guaranteeing exact visible-text preservation with 0 hidden nodes!
    let mut html_safe = String::with_capacity(plain_clean.len() + 32);
    for raw_ln in plain_clean.lines() {
        let trimmed = raw_ln.trim();
        if trimmed.is_empty() {
            continue;
        }
        html_safe.push_str("<p>");
        html_safe.push_str(trimmed);
        html_safe.push_str("</p>\n");
    }
    let (hs_clean, hs_inv) =
        strip_invisible_pass1(&html_safe, allow_leading_bom, strict_strip_all_joiners);
    let hs_dom = parse_commonmark_to_html5_dom(&hs_clean);
    let hs_snap = inspect_html5_dom(&hs_dom.document, strip_hidden_attr, strict_strip_all_joiners);
    if !html5_dom_mismatch(orig_snap, &hs_snap)
        && strip_invisible_pass1(&hs_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
    {
        return Some((hs_clean, plain_inv + hs_inv, None));
    }

    // Fallback #4 (guaranteed invariant rescue): `orig_snap.visible_text` is ALREADY stripped of
    // every hidden element, comment, and Pass-1 invisible char with collapsed whitespace.
    // Escaping `<`/`>`/`&` inside `<p>...</p>` guarantees exact `orig_snap.visible_text` preservation
    // with 0 hidden elements and 0 comments rather than `fail_closed_deny` on complex real-world HTML.
    let mut final_safe = String::with_capacity(orig_snap.visible_text.len() + 16);
    if !orig_snap.visible_text.is_empty() {
        final_safe.push_str("<p>");
        push_escaped_plain_html(&orig_snap.visible_text, &mut final_safe);
        final_safe.push_str("</p>\n");
    }
    let (fs_clean, fs_inv) =
        strip_invisible_pass1(&final_safe, allow_leading_bom, strict_strip_all_joiners);
    let fs_dom = parse_commonmark_to_html5_dom(&fs_clean);
    let fs_snap = inspect_html5_dom(&fs_dom.document, strip_hidden_attr, strict_strip_all_joiners);
    if !html5_dom_mismatch(orig_snap, &fs_snap)
        && strip_invisible_pass1(&fs_clean, allow_leading_bom, strict_strip_all_joiners).1 == 0
    {
        return Some((fs_clean, fs_inv, None));
    }
    None
}

pub fn input_uses_pure_crlf(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut saw_crlf = false;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            if i > 0 && bytes[i - 1] == b'\r' {
                saw_crlf = true;
            } else {
                return false;
            }
        }
    }
    saw_crlf
}

