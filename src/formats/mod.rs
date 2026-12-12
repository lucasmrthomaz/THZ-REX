pub mod archives;
pub mod bytecode;
pub mod firmware;
pub mod hexdump;
pub mod metrics;
pub mod native;

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::engines::r2_engine::R2Engine;

pub fn triage_file(path: &Path, strings_limit: usize) -> Result<Value, String> {
    let abs = fs::canonicalize(path)
        .map_err(|e| format!("Sample file not found ({}): {e}", path.display()))?;
    let data = fs::read(&abs).map_err(|e| format!("Failed to read {}: {e}", abs.display()))?;
    let hashes = metrics::compute_hashes(&data);
    let global_entropy = metrics::shannon_entropy(&data);
    let strings = metrics::extract_strings(&data, 4, strings_limit);

    let parsed = archives::triage_archive(&abs, &data)
        .or_else(|| bytecode::triage_bytecode(&abs, &data))
        .or_else(|| native::triage_native(&data, global_entropy))
        .unwrap_or_else(|| firmware::triage_firmware(&data));

    let mut out = json!({
        "file": abs.to_string_lossy().to_string(),
        "filename": abs.file_name().and_then(|n| n.to_str()).unwrap_or("sample"),
        "size": data.len(),
        "hashes": hashes,
        "global_entropy": global_entropy,
        "strings_sample": strings
    });
    if let (Some(dst), Some(src)) = (out.as_object_mut(), parsed.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}

pub fn disassemble_layer0(
    path: &Path,
    arch: &str,
    offset: usize,
    count: usize,
    address: Option<&str>,
) -> Result<Value, String> {
    let abs = fs::canonicalize(path)
        .map_err(|e| format!("Sample file not found ({}): {e}", path.display()))?;

    let arch_l = arch.to_lowercase();
    let is_x86 = matches!(arch_l.as_str(), "x86" | "x64" | "x86_64" | "amd64" | "i386");

    if let Some(addr_str) = address {
        if !addr_str.starts_with("0x") && !addr_str.starts_with("0X") {
            let r2 = R2Engine::new();
            if r2.available() {
                let ops = r2.disassemble(&abs, addr_str, count)?;
                return Ok(json!({"engine": "radare2/rizin", "address": addr_str, "instructions": ops}));
            }
        }
    }

    if is_x86 {
        let data = fs::read(&abs).map_err(|e| format!("Read error: {e}"))?;
        let (resolved_off, base_va) = if let Some(addr_str) = address {
            if let Ok(va) = hexdump::parse_hex_or_dec(addr_str) {
                let off = native::va_to_file_offset(&data, va).unwrap_or(offset);
                (off, va)
            } else {
                (offset, offset as u64)
            }
        } else {
            (offset, offset as u64)
        };
        let bits = if matches!(arch_l.as_str(), "x86" | "i386") { 32 } else { 64 };
        let insns = native::disassemble_x86(&data, bits, resolved_off, base_va, count);
        return Ok(json!({
            "engine": "iced-x86",
            "offset": resolved_off,
            "base_va": format!("0x{base_va:x}"),
            "instructions": insns
        }));
    }

    let r2 = R2Engine::new();
    if r2.available() {
        let addr = address
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("0x{offset:x}"));
        let ops = r2.disassemble(&abs, &addr, count)?;
        return Ok(json!({"engine": "radare2/rizin", "address": addr, "instructions": ops}));
    }

    Err(format!(
        "Disassembly for arch '{arch}' requires radare2/rizin; native iced-x86 supports x86/x64."
    ))
}
