"""Ghidra Headless decompiler wrapper with graceful fallback."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .doctor import _find_ghidra_headless
from .r2_engine import R2Engine


def decompile_with_ghidra(
    sample_path: str | Path, target_address: str = "entry0", timeout: int = 180
) -> dict[str, Any]:
    """Attempt C decompilation via Ghidra Headless, falling back to Radare2/Rizin."""
    headless = _find_ghidra_headless()
    sample = Path(sample_path).resolve()
    if headless:
        script_dir = Path(__file__).parent / "ghidra_scripts"
        with tempfile.TemporaryDirectory(prefix="thz_rex_ghidra_") as tmp:
            tmp_dir = Path(tmp)
            out_json = tmp_dir / "ghidra_out.json"
            cmd = [
                headless,
                str(tmp_dir),
                "RexProj",
                "-import",
                str(sample),
                "-scriptPath",
                str(script_dir),
                "-postScript",
                "RexDecompile.py",
                target_address,
                str(out_json),
                "-deleteProject",
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if out_json.is_file():
                data = json.loads(out_json.read_text(encoding="utf-8"))
                data["engine"] = "ghidra_headless"
                return data
            return {
                "engine": "ghidra_headless",
                "error": "Ghidra headless ran but did not produce output JSON.",
                "stderr_tail": proc.stderr[-1000:],
            }

    r2 = R2Engine()
    if r2.available:
        res = r2.decompile(sample, target_address)
        res["note"] = (
            "Ghidra Headless not installed; used Radare2/Rizin fallback. "
            "Run `thz-rex doctor` for Ghidra setup instructions."
        )
        return res

    return {
        "engine": "none",
        "error": "Neither Ghidra Headless nor Radare2/Rizin is available for native decompilation.",
    }
