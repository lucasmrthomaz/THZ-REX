---
name: rex-core
description: Master orchestration skill for the THZ-REX reverse engineering suite. Use when starting any binary analysis, managing .rexdb sessions, querying the Evidence Ledger, or exporting reports.
---

# THZ-REX Core Workflow

## MCP Tools (10 Tools)
1. `rex_doctor` — Inspect installed Python libraries and external backends (Ghidra, Radare2/Rizin, jadx, ilspycmd, wasm-tools, binwalk).
2. `rex_session` — `open`, `status`, `list`, `raw` (fetch truncated outputs by `raw_id`).
3. `rex_triage` — Multi-format Layer 0 triage (PE/ELF/Mach-O/DEX/APK/JVM/pyc/WASM/Firmware/ZIP/AR/MSI/NSIS).
4. `rex_disasm` — Disassembly (Capstone / Radare2) + optional Mermaid CFG.
5. `rex_decompile` — Multi-engine decompilation (Ghidra -> r2 `pdg`/`pdc` -> `ilspycmd` -> `jadx` -> `dis`).
6. `rex_xrefs` — Paginated function list, XREFs (`to`/`from`), and Mermaid CFG.
7. `rex_emulate` — Safe in-memory emulation (Unicorn -> r2 ESIL). Never executes on host.
8. `rex_annotate` — Persist `rename_symbol`, `define_type`, `add_comment`, `add_evidence`, or `list` in `.rexdb`.
9. `rex_diff` — Structural and functional comparison between two binaries.
10. `rex_export` — Export `.rexdb` knowledge base (`markdown`, `c_header`, `json`, `sarif`).

## Standard Operating Procedure
1. Run `rex_doctor` once if capabilities are unknown.
2. Run `rex_triage(path=...)` first to fingerprint format, hashes, entropy, sections, and strings.
3. Delegate deep analysis according to format family (`rex-triage`, `rex-deep-re`, `rex-bytecode`, `rex-firmware`, `rex-diff`).
4. Record every verified finding with `rex_annotate(action="add_evidence")` citing `address`/`file_offset` and `byte_excerpt`.
5. Export final deliverables with `rex_export`.
