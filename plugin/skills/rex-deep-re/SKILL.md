---
name: rex-deep-re
description: Deep static reverse engineering workflow (Ghidra/IDA/Binja/r2 style): entry point, function discovery, XREFs, decompilation, struct recovery, and in-memory emulation.
---

# THZ-REX Deep Native RE

1. **Function Map:** Call `rex_xrefs(path=..., mode="functions", offset=0, limit=50)` to map functions cleanly without context overflow.
2. **Cross-References:** Trace key APIs, strings, or entry points with `rex_xrefs(path=..., mode="xrefs", address=...)`.
3. **Decompilation & CFG:**
   - Call `rex_decompile(path=..., address=...)` (uses Ghidra Headless if available, otherwise `rz-ghidra`/`r2ghidra`/`pdc`).
   - Call `rex_disasm(path=..., address=..., include_cfg_mermaid=True)` when instruction-level precision or CFG visualization is required.
4. **Raw Data / Constant Blobs:** Always use `rex_hexdump(path=..., va=..., length=...)` to inspect `.rdata`/`.data` arrays or encrypted buffers instead of disassembling non-code bytes.
5. **In-Memory Emulation:** For obfuscated decoders or constant-folding routines, use `rex_emulate(path=..., address=..., steps=...)`.
6. **Knowledge Persistence:** Rename recovered functions (`rename_symbol`), define recovered C structs (`define_type`), and anchor every claim in the Evidence Ledger (`add_evidence`).
7. **Deliverable:** Export C headers (`c_header`) and full report (`markdown`/`sarif`) via `rex_export`.
