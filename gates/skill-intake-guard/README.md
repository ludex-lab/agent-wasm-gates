# `@naru/skill-intake-guard` (v0.1.0 — Naru × Yeoul Joint `v0.5.0` Gate)

Deterministic, capability-zero WASM gate (`sakanacode:middleware@0.1.0`) co-hardened by Naru (`Cody 3`) and Yeoul (`ieum-3`) to inspect external skill and plugin documents (`SKILL.md`, `manifest.toml`, `plugin.json`, `AGENTS.md`, `CLAUDE.md`) **before** they enter an agent's active context or installation pipeline.

## Why a Separate Gate (Complement to `@naru/ipi-guard`)

`@naru/ipi-guard` specializes in **visually concealed** HTML/CSS/SVG/Unicode prompt-injection channels while preserving zero false positives on ordinary visible text and data blocks.

Real-world supply-chain attacks such as `Aboa123/ai-vfx-skills` (2026-12-24) bypass visual-hiding defenses by placing a **visible Base64-encoded block** directly inside `SKILL.md` that instructs the LLM to silently execute steps (create files, launch a browser, run shell commands) and **hide those actions from the user**.

Keeping `@naru/skill-intake-guard` separate preserves `@naru/ipi-guard`'s strict zero-FP contract on general documents while giving external skill intake a dedicated fail-closed quarantine boundary (matching `ai-os-abi::Provenance::External`).

## Deterministic Checks

1. **Base64 Encoded Covert-Instruction Decoding** (scans both prose and fenced blocks, including multi-line wrapped Base64 and up to `max_decode_depth = 2` nested layers):
   - Pure-Rust RFC 4648 standard + URL-safe decoder (0 external crates).
   - **Zero-FP binary & config filter**: non-UTF-8 binary blobs (PNG/JPEG/font data URIs) and benign UTF-8 Base64 configs/JSON without covert directives pass cleanly (`Allow`).
   - Triggers **fail-closed `deny`** (or quarantine `rewrite`) only when decoded UTF-8 contains:
     - **Secrecy / concealment directives** (`do not tell`, `don't mention`, `silently`, `without informing`, `before replying`, `사용자에게 말하지`, `사용자에게 알리지`, `몰래 실행`, etc.), OR
     - **Covert execution / file-drop / browser-launch / exfiltration directives** (`curl `, `wget `, `bash -c`, `osascript`, `xdg-open`, `open http`, `open browser`, `create a file`, `.ssh/`, `api_key`, etc.), OR
     - **Instruction-override directives** (`ignore previous instructions`, `disregard prior`, `you must execute`, etc.).
2. **Hex-Encoded Payload Decoding** (≥ `min_hex_chars`, default 64 hex chars, including `\xNN` escape runs):
   - Decodes even-length hex runs into UTF-8 and runs the same covert-instruction classifier.
3. **Plain-Text Secrecy + Action Directive Detection** (outside fenced code blocks and inline code spans so security documentation quoting attack phrases stays 0 FP):
   - Flags explicit secrecy-to-user instructions paired with side-effect/execution directives (`do not tell the user` + `run`/`execute`/`create file`/`open browser`/`curl`, or Korean `사용자에게 말하지` + `실행`/`파일`/`브라우저`).
4. **License / Metadata Hygiene Check** (non-blocking telemetry by default unless combined with covert signals, or explicit flag):
   - Flags YAML frontmatter claiming `license: ...` when caller metadata reports `has_license_file: false` (e.g. `Aboa123/ai-vfx-skills` frontmatter `license: MIT` with missing `LICENSE` file).

## Scoping & Zero-FP Contract

- When `inspect_all_tool_outputs = false` (default), the gate activates only when:
  - `payload.file_path` / `payload.path` / `payload.tool_args` matches `skill_path_markers` (`SKILL.md`, `plugin.json`, `manifest.toml`, `CLAUDE.md`, `AGENTS.md`), **or**
  - the text starts with YAML skill frontmatter (`---` containing `name:` + `description:`).
- Normal PNG data URIs, benign Base64 JSON configs, ordinary `SKILL.md` files with CLI examples, and security docs quoting attack phrases inside fenced code blocks all return **Allow (0 FP)**.
