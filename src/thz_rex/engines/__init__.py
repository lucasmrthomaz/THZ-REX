"""Execution and static analysis engines (Doctor, Radare2/Rizin, Ghidra, Emulation)."""

from .doctor import run_doctor
from .emulation_engine import emulate_in_memory
from .ghidra_engine import decompile_with_ghidra
from .r2_engine import R2Engine

__all__ = ["run_doctor", "emulate_in_memory", "decompile_with_ghidra", "R2Engine"]
