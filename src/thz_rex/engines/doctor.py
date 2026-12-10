"""Dynamic discovery of installed Python libraries and external RE backends."""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from pathlib import Path
from typing import Any


def _find_ghidra_headless() -> str | None:
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir) / "support" / "analyzeHeadless.bat")
        candidates.append(Path(env_dir) / "support" / "analyzeHeadless")
    home = Path.home()
    candidates.extend(
        [
            home / "scoop" / "apps" / "ghidra" / "current" / "support" / "analyzeHeadless.bat",
            home / "ghidra" / "support" / "analyzeHeadless.bat",
            Path("C:/Program Files/ghidra/support/analyzeHeadless.bat"),
            Path("/opt/ghidra/support/analyzeHeadless"),
        ]
    )
    for name in ("analyzeHeadless", "analyzeHeadless.bat"):
        found = shutil.which(name)
        if found:
            return found
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _find_binary(names: list[str], extra_dirs: list[Path] | None = None) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for directory in extra_dirs or []:
        if not directory.is_dir():
            continue
        for name in names:
            cand = directory / name
            if cand.is_file():
                return str(cand)
    return None


def _has_python_module(mod: str) -> bool:
    return importlib.util.find_spec(mod) is not None


def run_doctor() -> dict[str, Any]:
    """Inspect all available RE layers, libraries, and external backends."""
    home = Path.home()
    dotnet_tools = home / ".dotnet" / "tools"
    scoop_shims = home / "scoop" / "shims"
    extra_dirs = [dotnet_tools, scoop_shims]

    py_libs = {
        mod: _has_python_module(mod)
        for mod in ("pefile", "elftools", "capstone", "lief", "unicorn", "r2pipe")
    }

    binaries = {
        "radare2": _find_binary(["radare2", "radare2.exe", "r2", "r2.exe"], extra_dirs),
        "rizin": _find_binary(["rizin", "rizin.exe", "rz", "rz.exe"], extra_dirs),
        "ghidra_headless": _find_ghidra_headless(),
        "jadx": _find_binary(["jadx", "jadx.bat", "jadx.cmd"], extra_dirs),
        "ilspycmd": _find_binary(["ilspycmd", "ilspycmd.exe", "ilspycmd.cmd"], extra_dirs),
        "wasm_tools": _find_binary(["wasm-tools", "wasm-tools.exe"], extra_dirs),
        "binwalk": _find_binary(["binwalk", "binwalk.exe"], extra_dirs),
        "objdump": _find_binary(["objdump", "objdump.exe"], extra_dirs),
    }

    recommendations: list[str] = []
    if not binaries["ghidra_headless"]:
        recommendations.append(
            "Ghidra Headless not found: install via `scoop install ghidra` or set GHIDRA_INSTALL_DIR for full C decompilation."
        )
    if not binaries["radare2"] and not binaries["rizin"]:
        recommendations.append(
            "Neither radare2 nor rizin found: install via `scoop install radare2` or `scoop install rizin`."
        )
    if not py_libs["capstone"]:
        recommendations.append(
            "Python `capstone` not installed: optional Layer 0 disassembler (`pip install capstone`)."
        )
    if not py_libs["unicorn"]:
        recommendations.append(
            "Python `unicorn` not installed: emulation falls back to r2 ESIL when radare2/rizin is present."
        )

    return {
        "python": sys.version.split()[0],
        "layers": {
            "layer0_builtin": {
                "ready": True,
                "pure_python_parsers": ["PE", "ELF", "Mach-O", "DEX/APK", "JVM", "PYC", "WASM", "Firmware/Carving", "ZIP/AR/MSI/NSIS"],
                "optional_python_libs": py_libs,
            },
            "layer1_deep_re": {
                "radare2_or_rizin": bool(binaries["radare2"] or binaries["rizin"]),
                "ghidra_headless": bool(binaries["ghidra_headless"]),
                "binaries": {
                    "radare2": binaries["radare2"],
                    "rizin": binaries["rizin"],
                    "ghidra_headless": binaries["ghidra_headless"],
                },
            },
            "layer2_specialists": {
                "jadx": binaries["jadx"],
                "ilspycmd": binaries["ilspycmd"],
                "wasm_tools": binaries["wasm_tools"],
                "binwalk": binaries["binwalk"],
                "objdump": binaries["objdump"],
            },
            "emulation": {
                "unicorn": py_libs["unicorn"],
                "esil_via_r2": bool(binaries["radare2"] or binaries["rizin"]),
            },
        },
        "recommendations": recommendations,
    }
