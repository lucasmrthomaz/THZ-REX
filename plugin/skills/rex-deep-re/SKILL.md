---
name: rex-deep-re
description: Deep static reverse engineering workflow (Ghidra/IDA/Binja/r2 style): entry point, function discovery, XREFs, decompilation, struct recovery, and in-memory emulation.
---

# THZ-REX Deep Native RE

1. **Function Map:** Call `rex_xrefs(path=..., mode="functions", offset=0, limit=50)` to map functions cleanly without context overflow.
2. **Cross-References:** Trace key APIs, strings, or entry points with `rex_xrefs(path=..., mode="xrefs", address=...)`.
3. **Decompilation & CFG:**
   - Call `rex_decompile(path=..., address=...)` (uses Ghidra Headless if available, otherwise `r2ghidra`/`pdc`).
   - Call `rex_disasm(path=..., address=..., include_cfg_mermaid=True)` when instruction-level precision or CFG visualization is required.
4. **In-Memory Emulation:** For obfuscated decoders or constant-folding routines, use `rex_emulate(path=..., arch=..., offset=..., steps=...)`.
5. **Knowledge Persistence:** Rename recovered functions (`rename_symbol`), define recovered C structs (`define_type`), and anchor every claim in the Evidence Ledger (`add_evidence`).
6. **Deliverable:** Export C headers (`c_header`) and full report (`markdown`/`sarif`) via `rex_export`.
