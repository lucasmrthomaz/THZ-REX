"""THZ-REX MCP Server (JSON-RPC 2.0 over stdio) — 10 paginated RE tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .analysis.diff import diff_binaries
from .analysis.exporter import export_report
from .engines.doctor import run_doctor
from .engines.emulation_engine import emulate_in_memory
from .engines.ghidra_engine import decompile_with_ghidra
from .engines.r2_engine import R2Engine
from .formats.bytecode import decompile_bytecode
from .formats.registry import disassemble_layer0, triage_file
from .storage.pagination import paginate_items, truncate_text
from .storage.rexdb import RexDatabase

SERVER_INFO = {"name": "thz-rex", "version": __version__}
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "rex_doctor",
        "description": "Inspect available THZ-REX layers, Python libs (pefile/pyelftools/capstone/lief/unicorn), and external RE backends (radare2, rizin, Ghidra, jadx, ilspycmd, wasm-tools, binwalk).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "rex_session",
        "description": "Manage .rexdb sample sessions: open a sample, inspect status, list tracked samples, or retrieve cached raw output by raw_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["open", "status", "list", "raw"]},
                "path": {"type": "string", "description": "Sample file path (for open/status)."},
                "sha256": {"type": "string", "description": "Sample SHA-256 (for status)."},
                "raw_id": {"type": "string", "description": "Cached output ID (for action='raw')."},
            },
            "required": ["action"],
        },
    },
    {
        "name": "rex_triage",
        "description": "Run multi-format Layer 0 triage (PE/ELF/Mach-O/DEX/APK/JVM/pyc/WASM/Firmware/ZIP/AR/MSI/NSIS), compute hashes/entropy/strings, and persist to .rexdb.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "strings_limit": {"type": "integer", "default": 100},
            },
            "required": ["path"],
        },
    },
    {
        "name": "rex_disasm",
        "description": "Paginated disassembly (Capstone Layer 0 or Radare2/Rizin Layer 1) with optional Mermaid CFG generation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "address": {"type": "string", "default": "entry0"},
                "offset": {"type": "integer", "default": 0},
                "count": {"type": "integer", "default": 40},
                "arch": {"type": "string", "default": "x64"},
                "include_cfg_mermaid": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "rex_decompile",
        "description": "Multi-engine decompilation: Ghidra Headless -> Radare2/Rizin (pdg/pdc) -> ilspycmd (.NET) -> jadx (APK/DEX) -> dis (.pyc).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "address": {"type": "string", "default": "entry0"},
                "max_chars": {"type": "integer", "default": 8000},
            },
            "required": ["path"],
        },
    },
    {
        "name": "rex_xrefs",
        "description": "Query cross-references (to/from), function list (paginated), or callgraph via Radare2/Rizin.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "mode": {"type": "string", "enum": ["xrefs", "functions", "cfg"], "default": "functions"},
                "address": {"type": "string", "default": "entry0"},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["path"],
        },
    },
    {
        "name": "rex_emulate",
        "description": "Safe in-memory emulation (Unicorn -> Radare2 ESIL) with strict step cap. Never executes samples natively on the host.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "arch": {"type": "string", "default": "x64"},
                "offset": {"type": "integer", "default": 0},
                "size": {"type": "integer", "default": 4096},
                "steps": {"type": "integer", "default": 30},
                "address": {"type": "string", "default": "entry0"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "rex_annotate",
        "description": "Persist analyst knowledge in .rexdb: rename_symbol, define_type, add_comment, add_evidence, or list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["rename_symbol", "define_type", "add_comment", "add_evidence", "list"],
                },
                "address": {"type": "string"},
                "name": {"type": "string"},
                "kind": {"type": "string", "default": "function"},
                "signature": {"type": "string"},
                "definition": {"type": "string"},
                "body": {"type": "string"},
                "claim": {"type": "string"},
                "file_offset": {"type": "integer"},
                "byte_excerpt": {"type": "string"},
                "engine": {"type": "string", "default": "analyst"},
                "confidence": {"type": "string", "default": "high"},
            },
            "required": ["path", "action"],
        },
    },
    {
        "name": "rex_diff",
        "description": "Compare two binaries structurally (size, sections, entropy, unique strings, functions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_a": {"type": "string"},
                "path_b": {"type": "string"},
            },
            "required": ["path_a", "path_b"],
        },
    },
    {
        "name": "rex_export",
        "description": "Export .rexdb knowledge base and Evidence Ledger as markdown, c_header, json, or sarif.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "format": {"type": "string", "enum": ["markdown", "c_header", "json", "sarif"], "default": "markdown"},
                "output_path": {"type": "string", "description": "Optional file path to write the exported report."},
            },
            "required": ["path"],
        },
    },
]


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "rex_doctor":
        return run_doctor()

    if name == "rex_session":
        action = args["action"]
        if action == "list":
            return {"samples": RexDatabase.list_samples()}
        if action == "raw":
            raw_id = args.get("raw_id", "")
            found = RexDatabase.find_cache_globally(raw_id)
            if not found:
                return {"error": f"Cached output `{raw_id}` not found."}
            sha, payload = found
            return {"raw_id": raw_id, "sha256": sha, "payload": payload}
        if action == "open":
            db = RexDatabase.open_for_sample(args["path"])
            return {"status": "opened", "db_path": str(db.db_path), "sample": db.get_meta()}
        if action == "status":
            db = (
                RexDatabase.open_by_sha256(args["sha256"])
                if args.get("sha256")
                else RexDatabase.open_for_sample(args["path"])
            )
            return {"db_path": str(db.db_path), **db.export_snapshot()}
        raise ValueError(f"Unknown rex_session action: {action}")

    if name == "rex_triage":
        path = args["path"]
        triage = triage_file(path, strings_limit=int(args.get("strings_limit", 100)))
        db = RexDatabase.open_for_sample(path)
        db.save_triage(triage)
        triage["rexdb_path"] = str(db.db_path)
        return triage

    if name == "rex_disasm":
        path = args["path"]
        res = disassemble_layer0(
            path,
            arch=str(args.get("arch", "x64")),
            offset=int(args.get("offset", 0)),
            count=int(args.get("count", 40)),
            address=args.get("address"),
        )
        if args.get("include_cfg_mermaid"):
            r2 = R2Engine()
            if r2.available:
                res["cfg_mermaid"] = r2.cfg_mermaid(path, address=str(args.get("address", "entry0")))
        return res

    if name == "rex_decompile":
        path = args["path"]
        db = RexDatabase.open_for_sample(path)
        triage = triage_file(path, strings_limit=20)
        fmt_name = str(triage.get("format_name", ""))
        if triage.get("format_family") == "bytecode" or ".net" in fmt_name.lower():
            res = decompile_bytecode(Path(path), fmt_name)
        else:
            res = decompile_with_ghidra(path, target_address=str(args.get("address", "entry0")))
        if "code" in res and isinstance(res["code"], str):
            truncated = truncate_text(res["code"], max_chars=int(args.get("max_chars", 8000)), db=db)
            res["code"] = truncated["text"]
            res["truncated"] = truncated["truncated"]
            res["total_chars"] = truncated["total_chars"]
            res["raw_id"] = truncated["raw_id"]
        return res

    if name == "rex_xrefs":
        path = args["path"]
        mode = args.get("mode", "functions")
        r2 = R2Engine()
        if not r2.available:
            return {"error": "Radare2/Rizin not available for XREFs/CFG."}
        if mode == "functions":
            funcs = r2.analyze_functions(path)
            return paginate_items(funcs, offset=int(args.get("offset", 0)), limit=int(args.get("limit", 50)))
        if mode == "cfg":
            return {"mermaid": r2.cfg_mermaid(path, address=str(args.get("address", "entry0")))}
        return r2.xrefs(path, address=str(args.get("address", "entry0")))

    if name == "rex_emulate":
        return emulate_in_memory(
            args["path"],
            arch=str(args.get("arch", "x64")),
            offset=int(args.get("offset", 0)),
            size=int(args.get("size", 4096)),
            steps=int(args.get("steps", 30)),
            address=str(args.get("address", "entry0")),
        )

    if name == "rex_annotate":
        db = RexDatabase.open_for_sample(args["path"])
        action = args["action"]
        if action == "rename_symbol":
            return db.rename_symbol(
                address=args["address"],
                name=args["name"],
                kind=args.get("kind", "function"),
                signature=args.get("signature"),
            )
        if action == "define_type":
            return db.define_type(
                name=args["name"],
                definition=args["definition"],
                kind=args.get("kind", "struct"),
            )
        if action == "add_comment":
            return db.add_comment(address=args["address"], body=args["body"])
        if action == "add_evidence":
            return db.add_evidence(
                claim=args["claim"],
                engine=args.get("engine", "analyst"),
                address=args.get("address"),
                file_offset=args.get("file_offset"),
                byte_excerpt=args.get("byte_excerpt"),
                confidence=args.get("confidence", "high"),
            )
        if action == "list":
            return db.list_annotations()
        raise ValueError(f"Unknown rex_annotate action: {action}")

    if name == "rex_diff":
        return diff_binaries(args["path_a"], args["path_b"])

    if name == "rex_export":
        db = RexDatabase.open_for_sample(args["path"])
        fmt = args.get("format", "markdown")
        content = export_report(db, fmt=fmt)
        out_path = args.get("output_path")
        if out_path:
            dest = Path(out_path).expanduser().resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            return {"exported_to": str(dest), "format": fmt, "chars": len(content)}
        truncated = truncate_text(content, max_chars=8000, db=db)
        return {"format": fmt, **truncated}

    raise ValueError(f"Unknown tool: {name}")


def process_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            data = handle_tool_call(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error in {tool_name}: {exc}"}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.lstrip("\ufeff").strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = process_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
