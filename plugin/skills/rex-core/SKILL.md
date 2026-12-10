---
name: rex-core
description: Master orchestration skill for the THZ-REX reverse engineering suite. Use when starting any binary analysis, managing .rexdb sessions, querying the Evidence Ledger, or exporting reports.
---

# THZ-REX Core Workflow

## MCP Tools (11 Tools)
1. `rex_doctor` — Inspect native Rust engines and external/AIO backends (`rizin`, `radare2`, Ghidra, `jadx`, `ilspycmd`, `wasm-tools`, `binwalk`).
2. `rex_session` — `open`, `status`, `list`, `raw` (fetch truncated outputs by `raw_id`).
3. `rex_triage` — Multi-format Layer 0 triage (PE/ELF/Mach-O/DEX/APK/JVM/pyc/WASM/Firmware/ZIP/AR/MSI/NSIS).
4. `rex_hexdump` — Raw byte reader (hex + ASCII + formatted hexdump) by `offset` or `va` (auto-maps `VA -> file_offset` in PE/ELF).
5. `rex_disasm` — Disassembly (`iced-x86` / `rizin` / `radare2`) + optional Mermaid CFG.
6. `rex_decompile` — Multi-engine decompilation (Ghidra -> `rizin`/`radare2` `pdg`/`pdc` -> `ilspycmd` -> `jadx`).
7. `rex_xrefs` — Paginated function list, XREFs (`to`/`from`), and Mermaid CFG.
8. `rex_emulate` — Safe in-memory ESIL emulation via `rizin`/`radare2`. Never executes on host.
9. `rex_annotate` — Persist `rename_symbol`, `define_type`, `add_comment`, `add_evidence`, or `list` in `.rexdb`.
10. `rex_diff` — Structural and functional comparison between two binaries.
11. `rex_export` — Export `.rexdb` knowledge base (`markdown`, `c_header`, `json`, `sarif`).

## Standard Operating Procedure
1. Run `rex_doctor` once if capabilities are unknown.
2. Run `rex_triage(path=...)` first to fingerprint format, hashes, entropy, sections, and strings.
3. Use `rex_hexdump` for raw data blobs in `.rdata`/`.data`, and delegate deep analysis according to format family (`rex-triage`, `rex-deep-re`, `rex-bytecode`, `rex-firmware`, `rex-diff`).
4. Record every verified finding with `rex_annotate(action="add_evidence")` citing `address`/`file_offset` and `byte_excerpt`.
5. Export final deliverables with `rex_export`.
