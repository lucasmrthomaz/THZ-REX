"""Safe in-memory emulation engine (Unicorn priority, r2 ESIL fallback)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from .r2_engine import R2Engine


def emulate_in_memory(
    sample_path: str | Path,
    arch: str = "x64",
    offset: int = 0,
    size: int = 4096,
    steps: int = 30,
    address: str = "entry0",
) -> dict[str, Any]:
    """Emulate instructions strictly in memory without host execution."""
    safe_steps = max(1, min(steps, 5000))
    sample = Path(sample_path).resolve()

    if importlib.util.find_spec("unicorn") is not None:
        import json
        import subprocess
        import sys

        raw = sample.read_bytes()[offset : offset + max(64, min(size, 1024 * 1024))]
        worker = (
            "import json, sys, unicorn; "
            "from unicorn import x86_const, arm64_const; "
            "raw = bytes.fromhex(sys.argv[1]); "
            "arch_l = sys.argv[2].lower(); "
            "steps = int(sys.argv[3]); "
            "base = 0x400000; "
            "msz = max(0x1000, ((len(raw) + 0xFFF) // 0x1000) * 0x1000); "
            "stk, ssz = 0x7FFF0000, 0x10000; "
            "uc = None; "
            "if arch_l in ('x64','x86_64','amd64'): uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64); sp, pc = x86_const.UC_X86_REG_RSP, x86_const.UC_X86_REG_RIP\n"
            "elif arch_l in ('x86','i386'): uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32); sp, pc = x86_const.UC_X86_REG_ESP, x86_const.UC_X86_REG_EIP\n"
            "elif arch_l in ('arm64','aarch64'): uc = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM); sp, pc = arm64_const.UC_ARM64_REG_SP, arm64_const.UC_ARM64_REG_PC\n"
            "if uc is None: print(json.dumps({'unsupported': True})); sys.exit(0)\n"
            "uc.mem_map(base, msz); uc.mem_map(stk, ssz); uc.mem_write(base, raw); uc.reg_write(sp, stk + ssz // 2); "
            "cnt = [0]\n"
            "def hk(u, a, s, d):\n"
            "    cnt[0] += 1\n"
            "    if cnt[0] >= steps: u.emu_stop()\n"
            "uc.hook_add(unicorn.UC_HOOK_CODE, hk); "
            "reason = 'step_limit_or_end'\n"
            "try: uc.emu_start(base, base + len(raw), timeout=2000000, count=steps)\n"
            "except Exception as e: reason = f'stopped: {e}'\n"
            "print(json.dumps({'engine':'unicorn','arch':sys.argv[2],'base_address':hex(base),'instructions_executed':cnt[0],'final_pc':hex(uc.reg_read(pc)),'stop_reason':reason}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", worker, raw.hex(), arch, str(safe_steps)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip().splitlines()[-1])
            if not data.get("unsupported"):
                return data

    r2 = R2Engine()
    if r2.available:
        return r2.emulate_esil(sample, address=address, steps=safe_steps)

    return {
        "engine": "none",
        "error": "Neither Unicorn nor radare2/rizin ESIL is available for in-memory emulation.",
    }
