---
name: rex-bytecode
description: Reverse engineering workflow for managed runtimes and bytecode (.NET/IL, Android APK/DEX, JVM .class/.jar, Python .pyc, WebAssembly .wasm).
---

# THZ-REX Managed Bytecode & VM RE

1. Run `rex_triage` to identify the runtime (`PE/.NET (CLR)`, `Android APK`, `Android DEX`, `JVM Class/JAR`, `Python .pyc`, `WebAssembly`).
2. Call `rex_decompile(path=...)` which automatically routes to:
   - `ilspycmd` for `.NET/IL` assemblies -> C# output
   - `jadx` for `APK`/`DEX` -> Java output
   - `cpython_dis` for `.pyc` -> safe bytecode disassembly without execution
3. If `raw_id` is returned due to truncation, inspect full decompiled output selectively via `rex_session(action="raw", raw_id=...)`.
4. For Android APKs containing native `.so` libraries (`native_libraries` in triage), extract safely and apply `rex-deep-re` to those `.so` targets.
