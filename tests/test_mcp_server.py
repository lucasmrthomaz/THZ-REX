"""End-to-end JSON-RPC stdio tests for the THZ-REX MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _rpc_session(requests: list[dict], env: dict[str, str]) -> list[dict]:
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "thz_rex.mcp_server"],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
        check=True,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_mcp_stdio_handshake_and_tools(tmp_path: Path) -> None:
    sample_a = tmp_path / "a.bin"
    sample_b = tmp_path / "b.bin"
    sample_a.write_bytes(b"\x00asm\x01\x00\x00\x00")
    sample_b.write_bytes(b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00")

    env = os.environ.copy()
    env["THZ_REX_HOME"] = str(tmp_path / "rex_home")

    responses = _rpc_session(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "rex_doctor", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "rex_triage", "arguments": {"path": str(sample_a)}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "rex_diff", "arguments": {"path_a": str(sample_a), "path_b": str(sample_b)}},
            },
        ],
        env=env,
    )

    assert responses[0]["result"]["serverInfo"]["name"] == "thz-rex"
    tools = {t["name"] for t in responses[1]["result"]["tools"]}
    assert len(tools) == 10
    assert {"rex_doctor", "rex_triage", "rex_decompile", "rex_emulate", "rex_export"} <= tools

    doc = json.loads(responses[2]["result"]["content"][0]["text"])
    assert doc["layers"]["layer0_builtin"]["ready"] is True

    triage = json.loads(responses[3]["result"]["content"][0]["text"])
    assert triage["format_family"] == "bytecode"

    diff = json.loads(responses[4]["result"]["content"][0]["text"])
    assert diff["size_delta"] == 6
