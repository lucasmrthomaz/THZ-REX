"""Structural and functional binary diffing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..engines.r2_engine import R2Engine
from ..formats.registry import triage_file


def diff_binaries(path_a: str | Path, path_b: str | Path) -> dict[str, Any]:
    """Compare two binaries structurally (sections, imports, strings, functions)."""
    triage_a = triage_file(path_a, strings_limit=300)
    triage_b = triage_file(path_b, strings_limit=300)

    secs_a = {s.get("name"): s for s in triage_a.get("sections", []) if isinstance(s, dict)}
    secs_b = {s.get("name"): s for s in triage_b.get("sections", []) if isinstance(s, dict)}

    strings_a = {s["value"] for s in triage_a.get("strings_sample", []) if "value" in s}
    strings_b = {s["value"] for s in triage_b.get("strings_sample", []) if "value" in s}

    common_strings = strings_a & strings_b
    union_strings = strings_a | strings_b
    string_similarity = round(len(common_strings) / len(union_strings), 4) if union_strings else 1.0

    result: dict[str, Any] = {
        "sample_a": {
            "filename": triage_a["filename"],
            "sha256": triage_a["hashes"]["sha256"],
            "size": triage_a["size"],
            "format": triage_a.get("format_name"),
            "entropy": triage_a["global_entropy"],
        },
        "sample_b": {
            "filename": triage_b["filename"],
            "sha256": triage_b["hashes"]["sha256"],
            "size": triage_b["size"],
            "format": triage_b.get("format_name"),
            "entropy": triage_b["global_entropy"],
        },
        "size_delta": triage_b["size"] - triage_a["size"],
        "sections_added": sorted(set(secs_b) - set(secs_a)),
        "sections_removed": sorted(set(secs_a) - set(secs_b)),
        "strings_only_in_a": sorted(strings_a - strings_b)[:50],
        "strings_only_in_b": sorted(strings_b - strings_a)[:50],
        "string_jaccard_similarity": string_similarity,
    }

    r2 = R2Engine()
    if r2.available and triage_a.get("format_family") == "native" and triage_b.get("format_family") == "native":
        try:
            funcs_a = {f.get("name") for f in r2.analyze_functions(path_a) if f.get("name")}
            funcs_b = {f.get("name") for f in r2.analyze_functions(path_b) if f.get("name")}
            result["functions_added"] = sorted(funcs_b - funcs_a)[:50]
            result["functions_removed"] = sorted(funcs_a - funcs_b)[:50]
        except Exception:
            pass

    return result
