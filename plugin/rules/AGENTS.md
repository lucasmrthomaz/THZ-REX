# THZ-REX Reverse Engineering Rules (ALWAYS ON)

- **Zero Native Sample Execution:** NEVER execute, load, or run an untrusted or analyzed binary directly on the host OS. Use `rex_triage`, `rex_hexdump`, `rex_disasm`, `rex_decompile`, `rex_xrefs`, and `rex_emulate` (in-memory only).
- **Evidence-First Discipline (Anti-Hallucination):** Never invent virtual addresses, file offsets, section names, imports, strings, or decompiled logic. Every non-trivial claim MUST cite an observed address/offset and be persisted in the `.rexdb` **Evidence Ledger** via `rex_annotate(action="add_evidence")`.
- **Raw Data Inspection:** Always use `rex_hexdump` (by `va` or `offset`) to read data blobs, keys, tables, or `.rdata`/`.data` buffers instead of feeding non-instruction bytes to a disassembler.
- **Token Economy & Pagination:** Prefer the `thz-rex` MCP tools over raw `radare2`/`objdump` dumps in terminal. Respect pagination (`offset`/`limit`) and retrieve full outputs on demand with `rex_session(action="raw", raw_id=...)`.
- **Persistent Knowledge Base:** Whenever you identify a function's purpose, recover a struct/type, or add an analyst note, persist it in `.rexdb` via `rex_annotate` so subsequent turns and subagents share the exact same knowledge base.
- **Delegation (EcoLLM OpenCode Overlay):** Heavy multi-function RE/code reconstruction tasks can be delegated to the EcoLLM OpenCode Overlay (`opencode_run`) when available; keep `.rexdb` synchronized (annotate evidence/symbols before and after delegation) so the delegated session and the main session share the same knowledge base.
