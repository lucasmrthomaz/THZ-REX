---
name: rex-triage
description: Rapid multi-format static triage methodology (hashes, format headers, section entropy, packer hints, imports/exports, strings).
---

# THZ-REX Triage Methodology

1. Call `rex_triage(path=...)` to obtain:
   - `hashes` (`sha256`, `sha1`, `md5`)
   - `format_family`, `format_name`, `arch`, `bits`, `endianness`
   - `sections` with per-section Shannon entropy
   - `packer_hints` (UPX, VMProtect, Themida, PyInstaller, high entropy)
   - `imports`, `exports`, and `strings_sample`
2. Flag high-entropy sections (`>= 7.2`) as potential packed/encrypted payloads.
3. For ELF binaries, inspect `hardening` (`nx`, `relro`, `pie`).
4. Record initial triage evidence in `.rexdb` via `rex_annotate(action="add_evidence")`.
