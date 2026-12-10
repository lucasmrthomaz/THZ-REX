---
name: rex-firmware
description: Reverse engineering workflow for firmware images, raw blobs, bootloaders, and embedded filesystems (entropy profiling and signature carving).
---

# THZ-REX Firmware & Raw Blob RE

1. Run `rex_triage(path=...)` on the raw blob.
2. Inspect `entropy_profile` to separate encrypted/compressed regions (`>= 7.2`) from executable code (`5.0 - 7.1`) and sparse tables/strings (`< 5.0`).
3. Inspect `carved_signatures` for embedded `ELF`, `PE`, `SquashFS`, `U-Boot`, `DTB`, `GZIP`, `XZ`, `ZIP`, `SQLite`, `DEX`, or `WASM` offsets.
4. Use `rex_disasm(path=..., arch=..., offset=...)` at candidate code offsets and `rex_annotate(action="add_evidence")` to map the firmware layout.
