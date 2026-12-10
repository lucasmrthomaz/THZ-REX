"""Tests for the PreToolUse safety guardrail hook."""

from __future__ import annotations

from pathlib import Path

from thz_rex.hook import evaluate_command
from thz_rex.storage.rexdb import RexDatabase


def test_hook_blocks_tracked_sample_and_allows_tools(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("THZ_REX_HOME", str(tmp_path / "rex_home"))
    sample = tmp_path / "malware_sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    RexDatabase.open_for_sample(sample)

    blocked = evaluate_command(f'& "{sample}" --flag')
    assert blocked["decision"] == "block"

    allowed_r2 = evaluate_command(f'r2 -q0 -c "aaa" "{sample}"')
    assert allowed_r2["decision"] == "allow"

    allowed_git = evaluate_command("git status")
    assert allowed_git["decision"] == "allow"
