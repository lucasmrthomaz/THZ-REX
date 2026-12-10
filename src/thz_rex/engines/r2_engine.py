"""Read-only Radare2 / Rizin engine wrapper (subprocesses with strict timeouts)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .doctor import _find_binary


class R2Engine:
    """Safe read-only wrapper around radare2 (`r2`) or `rizin`."""

    def __init__(self, binary_path: str | None = None) -> None:
        self.tool = binary_path or _find_binary(
            ["rizin", "rizin.exe", "radare2", "radare2.exe", "r2", "r2.exe"],
            [Path.home() / "scoop" / "shims"],
        )

    @property
    def available(self) -> bool:
        return self.tool is not None

    def run_commands(
        self, sample_path: str | Path, commands: list[str], timeout: int = 60
    ) -> str:
        if not self.tool:
            raise RuntimeError("Neither radare2 nor rizin is available in PATH.")
        cmd_str = "; ".join(commands)
        args = [
            self.tool,
            "-q0",
            "-e",
            "scr.color=0",
            "-e",
            "bin.relocs.apply=true",
            "-c",
            cmd_str,
            str(Path(sample_path).resolve()),
        ]
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.stdout

    def run_json(
        self, sample_path: str | Path, commands: list[str], timeout: int = 60
    ) -> Any:
        out = self.run_commands(sample_path, commands, timeout=timeout).strip()
        if not out:
            return []
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith("{") or line.startswith("["):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
        return json.loads(out)

    def analyze_functions(self, sample_path: str | Path) -> list[dict[str, Any]]:
        data = self.run_json(sample_path, ["aaa", "aflj"], timeout=90)
        return data if isinstance(data, list) else []

    def disassemble(
        self, sample_path: str | Path, address: str = "entry0", count: int = 40
    ) -> list[dict[str, Any]]:
        safe_count = max(1, min(count, 500))
        data = self.run_json(
            sample_path, ["aa", f"pdj {safe_count} @ {address}"], timeout=60
        )
        return data if isinstance(data, list) else []

    def decompile(self, sample_path: str | Path, address: str = "entry0") -> dict[str, Any]:
        # Try r2ghidra (`pdg`) first if available, then fallback to `pdc`
        out_pdg = self.run_commands(sample_path, ["aaa", f"pdg @ {address}"], timeout=90).strip()
        if out_pdg and "Cannot find" not in out_pdg and "Unknown command" not in out_pdg:
            return {"engine": "r2ghidra", "address": address, "code": out_pdg}
        out_pdc = self.run_commands(sample_path, ["aaa", f"pdc @ {address}"], timeout=90).strip()
        return {"engine": "r2_pdc", "address": address, "code": out_pdc}

    def xrefs(self, sample_path: str | Path, address: str) -> dict[str, Any]:
        refs_to = self.run_json(sample_path, ["aaa", f"axtj @ {address}"], timeout=60)
        refs_from = self.run_json(sample_path, ["aaa", f"axfj @ {address}"], timeout=60)
        return {
            "address": address,
            "xrefs_to": refs_to if isinstance(refs_to, list) else [],
            "xrefs_from": refs_from if isinstance(refs_from, list) else [],
        }

    def cfg_mermaid(self, sample_path: str | Path, address: str = "entry0") -> str:
        blocks_data = self.run_json(sample_path, ["aaa", f"agfj @ {address}"], timeout=60)
        if not isinstance(blocks_data, list) or not blocks_data:
            return 'flowchart TD\n    empty["No CFG blocks returned"]'
        func_obj = blocks_data[0] if isinstance(blocks_data[0], dict) else {}
        blocks = func_obj.get("blocks", [])
        if not blocks:
            return 'flowchart TD\n    empty["No CFG blocks in function"]'
        lines = ["flowchart TD"]
        node_ids: dict[int, str] = {}
        for idx, blk in enumerate(blocks):
            offset = blk.get("offset", idx)
            node_id = f"B{idx}"
            node_ids[offset] = node_id
            ops = blk.get("ops", [])[:4]
            preview = "; ".join(str(op.get("opcode", "")).replace('"', "'") for op in ops)
            if len(blk.get("ops", [])) > 4:
                preview += "; ..."
            label = f"0x{offset:x}: {preview}" if isinstance(offset, int) else f"{offset}: {preview}"
            lines.append(f'    {node_id}["{label}"]')
        for idx, blk in enumerate(blocks):
            src = f"B{idx}"
            jump = blk.get("jump")
            fail = blk.get("fail")
            if isinstance(jump, int) and jump in node_ids:
                lines.append(f"    {src} -->|jump| {node_ids[jump]}")
            if isinstance(fail, int) and fail in node_ids:
                lines.append(f"    {src} -->|fall| {node_ids[fail]}")
        return "\n".join(lines)

    def emulate_esil(
        self, sample_path: str | Path, address: str = "entry0", steps: int = 20
    ) -> dict[str, Any]:
        safe_steps = max(1, min(steps, 1000))
        regs = self.run_json(
            sample_path,
            ["aei", "aeim", f"s {address}", f"aes {safe_steps}", "arj"],
            timeout=60,
        )
        return {
            "engine": "r2_esil",
            "start_address": address,
            "steps": safe_steps,
            "registers": regs if isinstance(regs, dict) else {},
        }
