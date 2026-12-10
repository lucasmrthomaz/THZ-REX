"""Deterministic PreToolUse guardrail hook preventing accidental native sample execution."""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from .storage.rexdb import RexDatabase

_SAFE_ANALYSIS_TOOLS = {
    "python",
    "python.exe",
    "python3",
    "r2",
    "r2.exe",
    "radare2",
    "radare2.exe",
    "rizin",
    "rizin.exe",
    "jadx",
    "jadx.bat",
    "jadx.cmd",
    "ilspycmd",
    "ilspycmd.exe",
    "ilspycmd.cmd",
    "objdump",
    "objdump.exe",
    "thz-rex",
    "thz-rex.exe",
    "thz-rex.cmd",
    "pytest",
    "git",
    "gh",
}

_BINARY_EXEC_PATTERNS = re.compile(
    r"(?:^|[;&|]\s*)(?:\.\\|\./|&\s*['\"]?)([^\s'\";&|]+\.(?:exe|dll|bat|cmd|ps1|elf|bin|apk|jar|pyc))\b",
    re.IGNORECASE,
)


def evaluate_command(command: str) -> dict[str, Any]:
    """Evaluate a shell command and block direct execution of tracked samples."""
    if not command or not command.strip():
        return {"decision": "allow"}

    try:
        tokens = shlex.split(command, posix=False)
    except ValueError:
        tokens = command.split()

    if tokens:
        head = Path(tokens[0].strip("\"'")).name.lower()
        if head in _SAFE_ANALYSIS_TOOLS:
            return {"decision": "allow"}

    for match in _BINARY_EXEC_PATTERNS.finditer(command):
        candidate = match.group(1).strip("\"'")
        if Path(candidate).name.lower() in _SAFE_ANALYSIS_TOOLS:
            continue
        if RexDatabase.is_tracked_path(candidate):
            return {
                "decision": "block",
                "reason": (
                    f"THZ-REX Safety Guardrail: blocked direct host execution of tracked sample `{candidate}`. "
                    "Use `rex_triage`, `rex_disasm`, `rex_decompile`, or `rex_emulate` (in-memory only) instead."
                ),
            }

    return {"decision": "allow"}


def run_hook_stdin() -> int:
    """Read hook JSON from stdin and enforce PreToolUse policy. Always fail-open on parse error."""
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return 0
        payload = json.loads(raw)
        tool_input = payload.get("tool_input") or payload.get("arguments") or {}
        cmd = tool_input.get("CommandLine") or tool_input.get("command") or ""
        verdict = evaluate_command(str(cmd))
        if verdict.get("decision") == "block":
            sys.stderr.write(verdict["reason"] + "\n")
            return 2
    except Exception:
        return 0
    return 0
