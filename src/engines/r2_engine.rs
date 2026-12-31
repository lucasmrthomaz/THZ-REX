use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use super::doctor::find_binary;
use super::limited::{run_limited, EngineLimits};

pub struct R2Engine {
    pub tool: Option<String>,
}

impl R2Engine {
    pub fn new() -> Self {
        let tool = find_binary(&["rizin.exe", "rizin", "radare2.exe", "radare2", "r2.exe", "r2"]);
        Self { tool }
    }

    pub fn available(&self) -> bool {
        self.tool.is_some()
    }

    pub fn run_commands(&self, sample: &Path, commands: &[&str]) -> Result<String, String> {
        let tool = self
            .tool
            .as_deref()
            .ok_or_else(|| "Neither rizin nor radare2 is available.".to_string())?;
        let cmd_str = commands.join("; ");
        let mut cmd = Command::new(tool);
        cmd.args([
            "-q0",
            "-e",
            "scr.color=0",
            "-e",
            "bin.relocs.apply=true",
            "-c",
            &cmd_str,
        ])
        .arg(sample);
        let out = run_limited(&mut cmd, EngineLimits::r2())
            .map_err(|e| format!("{tool} {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    pub fn run_json(&self, sample: &Path, commands: &[&str]) -> Result<Value, String> {
        let raw = self.run_commands(sample, commands)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(json!([]));
        }
        for line in trimmed.lines().rev() {
            let l = line.trim();
            if l.starts_with('[') || l.starts_with('{') {
                if let Ok(val) = serde_json::from_str::<Value>(l) {
                    return Ok(val);
                }
            }
        }
        serde_json::from_str::<Value>(trimmed).map_err(|e| format!("Invalid JSON from r2/rizin: {e}"))
    }

    pub fn analyze_functions(&self, sample: &Path) -> Result<Vec<Value>, String> {
        let v = self.run_json(sample, &["aaa", "aflj"])?;
        Ok(v.as_array().cloned().unwrap_or_default())
    }

    pub fn disassemble(&self, sample: &Path, address: &str, count: usize) -> Result<Vec<Value>, String> {
        let safe_count = count.clamp(1, 500);
        let cmd = format!("pdj {safe_count} @ {address}");
        let v = self.run_json(sample, &["aa", &cmd])?;
        Ok(v.as_array().cloned().unwrap_or_default())
    }

    pub fn decompile(&self, sample: &Path, address: &str) -> Result<Value, String> {
        let cmd_pdg = format!("pdg @ {address}");
        let out_pdg = self.run_commands(sample, &["aaa", &cmd_pdg])?;
        let trimmed_pdg = out_pdg.trim();
        if !trimmed_pdg.is_empty()
            && !trimmed_pdg.contains("Cannot find")
            && !trimmed_pdg.contains("Unknown command")
        {
            return Ok(json!({"engine": "r2ghidra/rz-ghidra", "address": address, "code": trimmed_pdg}));
        }
        let cmd_pdc = format!("pdc @ {address}");
        let out_pdc = self.run_commands(sample, &["aaa", &cmd_pdc])?;
        Ok(json!({"engine": "r2_pdc", "address": address, "code": out_pdc.trim()}))
    }

    pub fn xrefs(&self, sample: &Path, address: &str) -> Result<Value, String> {
        let cmd_to = format!("axtj @ {address}");
        let cmd_from = format!("axfj @ {address}");
        let to_v = self.run_json(sample, &["aaa", &cmd_to]).unwrap_or_else(|_| json!([]));
        let from_v = self.run_json(sample, &["aaa", &cmd_from]).unwrap_or_else(|_| json!([]));
        Ok(json!({
            "address": address,
            "xrefs_to": to_v,
            "xrefs_from": from_v
        }))
    }

    pub fn cfg_mermaid(&self, sample: &Path, address: &str) -> Result<String, String> {
        let cmd = format!("agfj @ {address}");
        let data = self.run_json(sample, &["aaa", &cmd])?;
        let blocks = data
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|obj| obj.get("blocks"))
            .and_then(|b| b.as_array())
            .cloned()
            .unwrap_or_default();
        if blocks.is_empty() {
            return Ok("flowchart TD\n    empty[\"No CFG blocks returned\"]".to_string());
        }
        let mut lines = vec!["flowchart TD".to_string()];
        let mut node_map = std::collections::HashMap::new();
        for (idx, blk) in blocks.iter().enumerate() {
            let offset = blk.get("offset").and_then(|v| v.as_u64()).unwrap_or(idx as u64);
            let nid = format!("B{idx}");
            node_map.insert(offset, nid.clone());
            let ops = blk
                .get("ops")
                .and_then(|o| o.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(4)
                        .filter_map(|op| op.get("opcode").and_then(|s| s.as_str()))
                        .map(|s| s.replace('"', "'"))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            lines.push(format!("    {nid}[\"0x{offset:x}: {ops}\"]"));
        }
        for (idx, blk) in blocks.iter().enumerate() {
            let src = format!("B{idx}");
            if let Some(j) = blk.get("jump").and_then(|v| v.as_u64()) {
                if let Some(dst) = node_map.get(&j) {
                    lines.push(format!("    {src} -->|jump| {dst}"));
                }
            }
            if let Some(f) = blk.get("fail").and_then(|v| v.as_u64()) {
                if let Some(dst) = node_map.get(&f) {
                    lines.push(format!("    {src} -->|fall| {dst}"));
                }
            }
        }
        Ok(lines.join("\n"))
    }

    pub fn emulate_esil(&self, sample: &Path, address: &str, steps: usize) -> Result<Value, String> {
        let safe_steps = steps.clamp(1, 1000);
        let s_cmd = format!("s {address}");
        let aes_cmd = format!("aes {safe_steps}");
        let regs = self.run_json(sample, &["aei", "aeim", &s_cmd, &aes_cmd, "arj"])?;
        Ok(json!({
            "engine": "r2_esil",
            "start_address": address,
            "steps": safe_steps,
            "registers": regs
        }))
    }
}
