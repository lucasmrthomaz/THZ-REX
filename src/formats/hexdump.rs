use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use super::native::va_to_file_offset;

pub fn parse_hex_or_dec(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some(hex_part) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u64::from_str_radix(hex_part, 16).map_err(|e| format!("Invalid hex value '{trimmed}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("Invalid numeric value '{trimmed}': {e}"))
    }
}

pub fn read_bytes_hexdump(
    path: &Path,
    offset: Option<usize>,
    va_str: Option<&str>,
    length: usize,
) -> Result<Value, String> {
    let data = fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    let safe_len = length.clamp(1, 4096);

    let (resolved_offset, resolved_va): (usize, Option<String>) = if let Some(va_s) = va_str {
        let va = parse_hex_or_dec(va_s)?;
        let off = va_to_file_offset(&data, va).ok_or_else(|| {
            format!("Could not map VA {va_s} to a valid file offset in {}", path.display())
        })?;
        (off, Some(format!("0x{va:x}")))
    } else {
        (offset.unwrap_or(0), None)
    };

    if resolved_offset >= data.len() {
        return Err(format!(
            "Offset 0x{:x} ({}) exceeds file size ({} bytes).",
            resolved_offset,
            resolved_offset,
            data.len()
        ));
    }

    let end = (resolved_offset + safe_len).min(data.len());
    let slice = &data[resolved_offset..end];
    let raw_hex = hex::encode(slice);
    let ascii: String = slice
        .iter()
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
        .collect();

    let mut lines = Vec::new();
    let base_va_num = va_str.and_then(|s| parse_hex_or_dec(s).ok());
    for (idx, chunk) in slice.chunks(16).enumerate() {
        let addr = match base_va_num {
            Some(v) => format!("0x{:08x}", v + (idx * 16) as u64),
            None => format!("0x{:08x}", resolved_offset + idx * 16),
        };
        let hex_part: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let asc_part: String = chunk
            .iter()
            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
            .collect();
        lines.push(format!("{addr}  {:<47}  |{asc_part}|", hex_part.join(" ")));
    }

    Ok(json!({
        "file_offset": resolved_offset,
        "file_offset_hex": format!("0x{resolved_offset:x}"),
        "va": resolved_va,
        "length": slice.len(),
        "raw_hex": raw_hex,
        "ascii": ascii,
        "hexdump": lines.join("\n")
    }))
}
