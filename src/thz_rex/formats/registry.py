"""FormatRegistry: routes any binary/container to the highest-priority FormatAdapter."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from ..engines.r2_engine import R2Engine
from .archives import (
    ArLibraryAdapter,
    COFFObjectAdapter,
    NSISAdapter,
    OLE2MsiAdapter,
    ZipArchiveAdapter,
)
from .base import FormatAdapter
from .bytecode import APKAdapter, DEXAdapter, JVMAdapter, PycAdapter, WasmAdapter
from .firmware import FirmwareRawAdapter
from .metrics import compute_hashes, extract_strings, read_sample_bytes, shannon_entropy
from .native import ELFAdapter, MachOAdapter, PEAdapter


class FormatRegistry:
    def __init__(self) -> None:
        adapters: list[FormatAdapter] = [
            NSISAdapter(),
            PEAdapter(),
            ELFAdapter(),
            MachOAdapter(),
            APKAdapter(),
            DEXAdapter(),
            JVMAdapter(),
            PycAdapter(),
            WasmAdapter(),
            ZipArchiveAdapter(),
            ArLibraryAdapter(),
            OLE2MsiAdapter(),
            COFFObjectAdapter(),
            FirmwareRawAdapter(),
        ]
        self.adapters = sorted(adapters, key=lambda a: a.priority)

    def detect(self, path: Path, header: bytes) -> FormatAdapter:
        for adapter in self.adapters:
            if adapter.can_handle(path, header):
                return adapter
        return self.adapters[-1]


_REGISTRY = FormatRegistry()


def triage_file(file_path: str | Path, strings_limit: int = 100) -> dict[str, Any]:
    """Perform full Layer 0 triage across any supported format."""
    path = Path(file_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Sample file not found: {path}")

    data = read_sample_bytes(path)
    adapter = _REGISTRY.detect(path, data[:16384])
    parsed = adapter.triage(path, data)
    hashes = compute_hashes(data)
    global_entropy = shannon_entropy(data)
    strings = extract_strings(data, limit=strings_limit)

    return {
        "file": str(path),
        "filename": path.name,
        "size": len(data),
        "hashes": hashes,
        "global_entropy": global_entropy,
        **parsed,
        "strings_sample": strings,
    }


def disassemble_layer0(
    file_path: str | Path,
    arch: str = "x64",
    offset: int = 0,
    count: int = 40,
    address: str | None = None,
) -> dict[str, Any]:
    """Disassemble instructions using Capstone (Layer 0) or Radare2/Rizin (Layer 1)."""
    path = Path(file_path).expanduser().resolve()
    if address and not address.startswith("0x") and R2Engine().available:
        r2 = R2Engine()
        ops = r2.disassemble(path, address=address, count=count)
        return {"engine": "radare2", "address": address, "instructions": ops}

    if importlib.util.find_spec("capstone") is not None:
        import capstone  # type: ignore

        raw = path.read_bytes()[offset : offset + max(64, count * 15)]
        arch_l = arch.lower()
        if arch_l in ("x64", "x86_64", "amd64"):
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif arch_l in ("x86", "i386"):
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        elif arch_l in ("arm64", "aarch64"):
            cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        elif arch_l == "arm":
            cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        else:
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

        base = int(address, 16) if address and address.startswith("0x") else offset
        insns = []
        for insn in cs.disasm(raw, base):
            insns.append(
                {
                    "address": hex(insn.address),
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                }
            )
            if len(insns) >= count:
                break
        return {"engine": "capstone", "offset": offset, "instructions": insns}

    r2 = R2Engine()
    if r2.available:
        ops = r2.disassemble(path, address=address or f"0x{offset:x}", count=count)
        return {"engine": "radare2", "address": address or hex(offset), "instructions": ops}

    return {"engine": "none", "error": "Neither Capstone nor Radare2/Rizin is available."}
