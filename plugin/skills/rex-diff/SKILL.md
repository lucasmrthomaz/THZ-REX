---
name: rex-diff
description: Binary diffing workflow for comparing two versions of a binary, patch analysis, and change verification.
---

# THZ-REX Binary Diffing

1. Run `rex_diff(path_a=..., path_b=...)`.
2. Review:
   - `size_delta`, `sections_added`, `sections_removed`
   - `string_jaccard_similarity` and `strings_only_in_a` / `strings_only_in_b`
   - `functions_added` / `functions_removed` (when Radare2/Rizin is available)
3. Decompile modified or newly added functions in both binaries using `rex_decompile` and record findings in `.rexdb`.
