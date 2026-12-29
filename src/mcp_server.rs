use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::analysis::diff::diff_binaries;
use crate::analysis::exporter::export_report;
use crate::engines::doctor::{run_doctor, run_doctor_e2e};
use crate::engines::ghidra_engine::decompile_with_ghidra;
use crate::engines::r2_engine::R2Engine;
use crate::formats::bytecode::decompile_bytecode;
use crate::formats::hexdump::read_bytes_hexdump;
use crate::formats::{disassemble_layer0, triage_file};
use crate::storage::pagination::{paginate_items, truncate_text};
use crate::storage::rexdb::RexDatabase;

const PROTOCOL_VERSION: &str = "2024-11-05";

pub fn tools_list() -> Value {
    json!([
        {
            "name": "rex_doctor",
            "description": "Inspect THZ-REX native Rust engines and external backends (rizin, radare2, Ghidra, jadx, ilspycmd, wasm-tools, binwalk). Set e2e=true for read-only end-to-end verification.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "e2e": {"type": "boolean", "default": false}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "rex_session",
            "description": "Manage .rexdb sample sessions: open a sample, inspect status, list tracked samples, or retrieve cached raw output by raw_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["open", "status", "list", "raw"]},
                    "path": {"type": "string"},
                    "sha256": {"type": "string"},
                    "raw_id": {"type": "string"}
                },
                "required": ["action"]
            }
        },
        {
            "name": "rex_triage",
            "description": "Run multi-format Layer 0 triage (PE/ELF/Mach-O/DEX/APK/JVM/pyc/WASM/Firmware/ZIP/AR/MSI/NSIS) and persist to .rexdb.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "strings_limit": {"type": "integer", "default": 50}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_hexdump",
            "description": "Read raw bytes as hex + ASCII + formatted hexdump by file_offset or virtual address (VA -> file_offset translation for PE/ELF).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer", "description": "File offset in bytes (used when va is omitted)."},
                    "va": {"type": "string", "description": "Virtual address (e.g. '0x406060') mapped via PE/ELF sections."},
                    "length": {"type": "integer", "default": 64}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_disasm",
            "description": "Paginated disassembly (native iced-x86 for x86/x64 or Rizin/Radare2) with optional Mermaid CFG.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "address": {"type": "string", "default": "entry0"},
                    "offset": {"type": "integer", "default": 0},
                    "count": {"type": "integer", "default": 40},
                    "arch": {"type": "string", "default": "x64"},
                    "include_cfg_mermaid": {"type": "boolean", "default": false}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_decompile",
            "description": "Multi-engine decompilation: Ghidra Headless -> Rizin/Radare2 (pdg/pdc) -> ilspycmd (.NET) -> jadx (APK/DEX).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "address": {"type": "string", "default": "entry0"},
                    "max_chars": {"type": "integer", "default": 8000}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_xrefs",
            "description": "Query cross-references (to/from), function list (paginated), or Mermaid CFG via Rizin/Radare2.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "mode": {"type": "string", "enum": ["xrefs", "functions", "cfg"], "default": "functions"},
                    "address": {"type": "string", "default": "entry0"},
                    "offset": {"type": "integer", "default": 0},
                    "limit": {"type": "integer", "default": 50}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_emulate",
            "description": "Safe in-memory emulation via Rizin/Radare2 ESIL with strict step cap. Never executes samples natively on host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "steps": {"type": "integer", "default": 30},
                    "address": {"type": "string", "default": "entry0"}
                },
                "required": ["path"]
            }
        },
        {
            "name": "rex_annotate",
            "description": "Persist analyst knowledge in .rexdb: rename_symbol, define_type, add_comment, add_evidence, or list.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "action": {"type": "string", "enum": ["rename_symbol", "define_type", "add_comment", "add_evidence", "list"]},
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
                    "confidence": {"type": "string", "default": "high"}
                },
                "required": ["path", "action"]
            }
        },
        {
            "name": "rex_diff",
            "description": "Compare two binaries structurally (size, sections, entropy, unique strings, functions).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path_a": {"type": "string"},
                    "path_b": {"type": "string"}
                },
                "required": ["path_a", "path_b"]
            }
        },
        {
            "name": "rex_export",
            "description": "Export .rexdb knowledge base and Evidence Ledger as markdown, c_header, json, or sarif.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "format": {"type": "string", "enum": ["markdown", "c_header", "json", "sarif"], "default": "markdown"},
                    "output_path": {"type": "string"}
                },
                "required": ["path"]
            }
        }
    ])
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("Missing required string argument: {key}"))
}

pub fn handle_tool_call(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "rex_doctor" => {
            let e2e = args.get("e2e").and_then(|v| v.as_bool()).unwrap_or(false);
            if e2e {
                Ok(run_doctor_e2e())
            } else {
                Ok(run_doctor())
            }
        }
        "rex_session" => {
            let action = req_str(args, "action")?;
            match action {
                "list" => Ok(json!({"samples": RexDatabase::list_samples()})),
                "raw" => {
                    let raw_id = args.get("raw_id").and_then(|v| v.as_str()).unwrap_or("");
                    match RexDatabase::find_cache_globally(raw_id) {
                        Some((sha, payload)) => {
                            Ok(json!({"raw_id": raw_id, "sha256": sha, "payload": payload}))
                        }
                        None => Ok(json!({"error": format!("Cached output `{raw_id}` not found.")})),
                    }
                }
                "open" => {
                    let p = req_str(args, "path")?;
                    let db = RexDatabase::open_for_sample(Path::new(p))?;
                    Ok(json!({
                        "status": "opened",
                        "db_path": db.db_path.to_string_lossy().to_string(),
                        "sample": db.get_meta()?
                    }))
                }
                "status" => {
                    let db = if let Some(sha) = args.get("sha256").and_then(|v| v.as_str()) {
                        RexDatabase::open_by_sha256(sha)?
                    } else {
                        RexDatabase::open_for_sample(Path::new(req_str(args, "path")?))?
                    };
                    let mut snap = db.export_snapshot()?;
                    if let Some(obj) = snap.as_object_mut() {
                        obj.insert(
                            "db_path".to_string(),
                            json!(db.db_path.to_string_lossy().to_string()),
                        );
                    }
                    Ok(snap)
                }
                other => Err(format!("Unknown rex_session action: {other}")),
            }
        }
        "rex_triage" => {
            let path = Path::new(req_str(args, "path")?);
            let limit = args.get("strings_limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            let mut triage = triage_file(path, limit)?;
            let db = RexDatabase::open_for_sample(path)?;
            db.save_triage(&triage)?;
            if let Some(obj) = triage.as_object_mut() {
                obj.insert(
                    "rexdb_path".to_string(),
                    json!(db.db_path.to_string_lossy().to_string()),
                );
            }
            Ok(triage)
        }
        "rex_hexdump" => {
            let path = Path::new(req_str(args, "path")?);
            let offset = args.get("offset").and_then(|v| v.as_u64()).map(|v| v as usize);
            let va = args.get("va").and_then(|v| v.as_str());
            let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
            read_bytes_hexdump(path, offset, va, length)
        }
        "rex_disasm" => {
            let path = Path::new(req_str(args, "path")?);
            let arch = args.get("arch").and_then(|v| v.as_str()).unwrap_or("x64");
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(40) as usize;
            let address = args.get("address").and_then(|v| v.as_str());
            let mut res = disassemble_layer0(path, arch, offset, count, address)?;
            if args.get("include_cfg_mermaid").and_then(|v| v.as_bool()).unwrap_or(false) {
                let r2 = R2Engine::new();
                if r2.available() {
                    if let Ok(cfg) = r2.cfg_mermaid(path, address.unwrap_or("entry0")) {
                        if let Some(obj) = res.as_object_mut() {
                            obj.insert("cfg_mermaid".to_string(), json!(cfg));
                        }
                    }
                }
            }
            Ok(res)
        }
        "rex_decompile" => {
            let path = Path::new(req_str(args, "path")?);
            let address = args.get("address").and_then(|v| v.as_str()).unwrap_or("entry0");
            let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(8000) as usize;
            let db = RexDatabase::open_for_sample(path)?;
            let triage = triage_file(path, 20)?;
            let fmt_name = triage.get("format_name").and_then(|v| v.as_str()).unwrap_or("");
            let is_bytecode = triage.get("format_family").and_then(|v| v.as_str()) == Some("bytecode")
                || fmt_name.to_lowercase().contains(".net");
            let mut res = if is_bytecode {
                decompile_bytecode(path, fmt_name)
            } else {
                decompile_with_ghidra(path, address)
            };
            if let Some(code) = res.get("code").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                let trunc = truncate_text(&code, max_chars, Some(&db));
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("code".to_string(), trunc["text"].clone());
                    obj.insert("truncated".to_string(), trunc["truncated"].clone());
                    obj.insert("total_chars".to_string(), trunc["total_chars"].clone());
                    obj.insert("raw_id".to_string(), trunc["raw_id"].clone());
                }
            }
            Ok(res)
        }
        "rex_xrefs" => {
            let path = Path::new(req_str(args, "path")?);
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("functions");
            let address = args.get("address").and_then(|v| v.as_str()).unwrap_or("entry0");
            let r2 = R2Engine::new();
            if !r2.available() {
                return Ok(json!({"error": "Rizin/Radare2 not available for XREFs/CFG."}));
            }
            match mode {
                "functions" => {
                    let funcs = r2.analyze_functions(path)?;
                    let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                    Ok(paginate_items(funcs, offset, limit))
                }
                "cfg" => Ok(json!({"mermaid": r2.cfg_mermaid(path, address)?})),
                _ => r2.xrefs(path, address),
            }
        }
        "rex_emulate" => {
            let path = Path::new(req_str(args, "path")?);
            let steps = args.get("steps").and_then(|v| v.as_u64()).unwrap_or(30) as usize;
            let address = args.get("address").and_then(|v| v.as_str()).unwrap_or("entry0");
            let r2 = R2Engine::new();
            if !r2.available() {
                return Ok(json!({"engine": "none", "error": "Rizin/Radare2 not available for ESIL emulation."}));
            }
            r2.emulate_esil(path, address, steps)
        }
        "rex_annotate" => {
            let path = Path::new(req_str(args, "path")?);
            let db = RexDatabase::open_for_sample(path)?;
            match req_str(args, "action")? {
                "rename_symbol" => db.rename_symbol(
                    req_str(args, "address")?,
                    req_str(args, "name")?,
                    args.get("kind").and_then(|v| v.as_str()).unwrap_or("function"),
                    args.get("signature").and_then(|v| v.as_str()),
                ),
                "define_type" => db.define_type(
                    req_str(args, "name")?,
                    req_str(args, "definition")?,
                    args.get("kind").and_then(|v| v.as_str()).unwrap_or("struct"),
                ),
                "add_comment" => db.add_comment(req_str(args, "address")?, req_str(args, "body")?),
                "add_evidence" => db.add_evidence(
                    req_str(args, "claim")?,
                    args.get("engine").and_then(|v| v.as_str()).unwrap_or("analyst"),
                    args.get("address").and_then(|v| v.as_str()),
                    args.get("file_offset").and_then(|v| v.as_i64()),
                    args.get("byte_excerpt").and_then(|v| v.as_str()),
                    args.get("confidence").and_then(|v| v.as_str()).unwrap_or("high"),
                ),
                "list" => db.list_annotations(),
                other => Err(format!("Unknown rex_annotate action: {other}")),
            }
        }
        "rex_diff" => diff_binaries(
            Path::new(req_str(args, "path_a")?),
            Path::new(req_str(args, "path_b")?),
        ),
        "rex_export" => {
            let path = Path::new(req_str(args, "path")?);
            let db = RexDatabase::open_for_sample(path)?;
            let fmt = args.get("format").and_then(|v| v.as_str()).unwrap_or("markdown");
            let content = export_report(&db, fmt)?;
            if let Some(out_path) = args.get("output_path").and_then(|v| v.as_str()) {
                let dest = Path::new(out_path);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(dest, &content).map_err(|e| e.to_string())?;
                return Ok(json!({
                    "exported_to": dest.to_string_lossy().to_string(),
                    "format": fmt,
                    "chars": content.chars().count()
                }));
            }
            let trunc = truncate_text(&content, 4000, Some(&db));
            Ok(json!({
                "format": fmt,
                "text": trunc["text"],
                "truncated": trunc["truncated"],
                "total_chars": trunc["total_chars"],
                "raw_id": trunc["raw_id"]
            }))
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

pub fn process_request(req: &Value) -> Option<Value> {
    let req_id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").unwrap_or(&Value::Null);

    match method {
        "notifications/initialized" => None,
        "ping" => Some(json!({"jsonrpc": "2.0", "id": req_id, "result": {}})),
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "thz-rex", "version": env!("CARGO_PKG_VERSION")}
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": tools_list()}
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            match handle_tool_call(tool_name, arguments) {
                Ok(data) => {
                    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": text}],
                            "isError": false
                        }
                    }))
                }
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": format!("Error in {tool_name}: {err}")}],
                        "isError": true
                    }
                })),
            }
        }
        _ => req_id.map(|id| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("Method not found: {method}")}
            })
        }),
    }
}

pub fn run_mcp_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let Ok(raw_line) = line_res else {
            break;
        };
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(req) => {
                if let Some(resp) = process_request(&req) {
                    let _ = writeln!(out, "{}", serde_json::to_string(&resp).unwrap_or_default());
                    let _ = out.flush();
                }
            }
            Err(e) => {
                let err = json!({"jsonrpc": "2.0", "id": Value::Null, "error": {"code": -32700, "message": e.to_string()}});
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
            }
        }
    }
}
