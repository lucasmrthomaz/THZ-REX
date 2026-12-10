"""THZ-REX Command-Line Interface."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .analysis.diff import diff_binaries
from .analysis.exporter import export_report
from .engines.doctor import run_doctor
from .formats.registry import disassemble_layer0, triage_file
from .hook import run_hook_stdin
from .mcp_server import handle_tool_call
from .mcp_server import main as run_mcp_main
from .storage.rexdb import RexDatabase


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="thz-rex", description="THZ-REX Reverse Engineering Suite CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Check installed Python libs and external RE backends")

    p_triage = sub.add_parser("triage", help="Run multi-format triage and save to .rexdb")
    p_triage.add_argument("path")
    p_triage.add_argument("--strings", type=int, default=100)

    p_dis = sub.add_parser("disasm", help="Disassemble instructions")
    p_dis.add_argument("path")
    p_dis.add_argument("--arch", default="x64")
    p_dis.add_argument("--offset", type=int, default=0)
    p_dis.add_argument("--count", type=int, default=40)
    p_dis.add_argument("--address", default=None)

    p_dec = sub.add_parser("decompile", help="Decompile function/sample")
    p_dec.add_argument("path")
    p_dec.add_argument("--address", default="entry0")

    p_diff = sub.add_parser("diff", help="Compare two binaries")
    p_diff.add_argument("path_a")
    p_diff.add_argument("path_b")

    p_exp = sub.add_parser("export", help="Export .rexdb report")
    p_exp.add_argument("path")
    p_exp.add_argument("--format", default="markdown", choices=["markdown", "c_header", "json", "sarif"])
    p_exp.add_argument("--out", default=None)

    p_db = sub.add_parser("db", help="List or inspect .rexdb databases")
    p_db.add_argument("action", choices=["list", "show"])
    p_db.add_argument("--path", default=None)
    p_db.add_argument("--sha256", default=None)

    p_raw = sub.add_parser("raw", help="Retrieve cached full output by raw_id")
    p_raw.add_argument("raw_id")

    p_hook = sub.add_parser("hook", help="Internal Antigravity hook handler")
    p_hook.add_argument("stage", choices=["pre-tool"])

    sub.add_parser("mcp", help="Run THZ-REX MCP stdio server")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "doctor":
        _print_json(run_doctor())
        return 0
    if args.command == "triage":
        _print_json(handle_tool_call("rex_triage", {"path": args.path, "strings_limit": args.strings}))
        return 0
    if args.command == "disasm":
        _print_json(
            disassemble_layer0(
                args.path, arch=args.arch, offset=args.offset, count=args.count, address=args.address
            )
        )
        return 0
    if args.command == "decompile":
        _print_json(handle_tool_call("rex_decompile", {"path": args.path, "address": args.address}))
        return 0
    if args.command == "diff":
        _print_json(diff_binaries(args.path_a, args.path_b))
        return 0
    if args.command == "export":
        db = RexDatabase.open_for_sample(args.path)
        content = export_report(db, fmt=args.format)
        if args.out:
            from pathlib import Path

            Path(args.out).write_text(content, encoding="utf-8")
            print(f"Exported to {args.out}")
        else:
            print(content)
        return 0
    if args.command == "db":
        if args.action == "list":
            _print_json(RexDatabase.list_samples())
        else:
            db = (
                RexDatabase.open_by_sha256(args.sha256)
                if args.sha256
                else RexDatabase.open_for_sample(args.path)
            )
            _print_json(db.export_snapshot())
        return 0
    if args.command == "raw":
        found = RexDatabase.find_cache_globally(args.raw_id)
        if not found:
            sys.stderr.write(f"raw_id `{args.raw_id}` not found.\n")
            return 1
        print(found[1])
        return 0
    if args.command == "hook":
        return run_hook_stdin()
    if args.command == "mcp":
        run_mcp_main()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
