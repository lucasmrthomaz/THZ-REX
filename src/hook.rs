use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};

use crate::storage::rexdb::RexDatabase;

const SAFE_TOOLS: &[&str] = &[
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
    "cargo",
    "rustc",
    "git",
    "gh",
];

const BINARY_EXTS: &[&str] = &[
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".elf", ".bin", ".apk", ".jar", ".pyc",
];

pub fn evaluate_command(command: &str) -> Value {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return json!({"decision": "allow"});
    }

    let first_tok = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '"' || c == '\'');
    let head = Path::new(first_tok)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if SAFE_TOOLS.contains(&head.as_str()) {
        return json!({"decision": "allow"});
    }

    // Scan tokens for direct invocation of tracked binary paths
    for raw_tok in trimmed.split_whitespace() {
        let cand = raw_tok.trim_matches(|c| c == '"' || c == '\'' || c == '&' || c == ';');
        let lower = cand.to_lowercase();
        if BINARY_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            let fname = Path::new(cand)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_lowercase();
            if SAFE_TOOLS.contains(&fname.as_str()) {
                continue;
            }
            if RexDatabase::is_tracked_path(cand) {
                return json!({
                    "decision": "block",
                    "reason": format!(
                        "THZ-REX Safety Guardrail: blocked direct host execution of tracked sample `{cand}`. Use `rex_triage`, `rex_hexdump`, `rex_disasm`, `rex_decompile`, or `rex_emulate` instead."
                    )
                });
            }
        }
    }

    json!({"decision": "allow"})
}

pub fn run_hook_stdin() -> i32 {
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() || raw.trim().is_empty() {
        return 0;
    }
    let Ok(payload) = serde_json::from_str::<Value>(&raw) else {
        return 0;
    };
    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("arguments"))
        .unwrap_or(&Value::Null);
    let cmd = tool_input
        .get("CommandLine")
        .or_else(|| tool_input.get("command"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let verdict = evaluate_command(cmd);
    if verdict.get("decision").and_then(|v| v.as_str()) == Some("block") {
        let reason = verdict
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Blocked by THZ-REX safety guardrail.");
        eprintln!("{reason}");
        return 2;
    }
    0
}
