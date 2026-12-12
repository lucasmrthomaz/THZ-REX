use std::fs::File;
use std::path::Path;

use serde_json::{json, Value};
use zip::ZipArchive;

pub fn triage_archive(path: &Path, data: &[u8]) -> Option<Value> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    // NSIS installer (PE + NullsoftInst marker)
    if data.starts_with(b"MZ") && data.windows(12).take(8192).any(|w| w == b"NullsoftInst") {
        let off = data.windows(12).position(|w| w == b"NullsoftInst");
        return Some(json!({
            "format_family": "archive",
            "format_name": "NSIS Installer (PE + Nullsoft payload)",
            "arch": "x86",
            "bits": 32,
            "endianness": "little",
            "nsis_signature_offset": off.map(|o| format!("0x{o:x}"))
        }));
    }

    // ZIP container
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        if let Ok(file) = File::open(path) {
            if let Ok(mut archive) = ZipArchive::new(file) {
                let mut entries = Vec::new();
                let mut total_uncompressed = 0u64;
                let mut zip_slip = Vec::new();
                for i in 0..archive.len().min(300) {
                    if let Ok(entry) = archive.by_index(i) {
                        let name = entry.name().to_string();
                        total_uncompressed = total_uncompressed.saturating_add(entry.size());
                        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
                            zip_slip.push(name.clone());
                        }
                        entries.push(json!({
                            "name": name,
                            "compressed_size": entry.compressed_size(),
                            "uncompressed_size": entry.size()
                        }));
                    }
                }
                return Some(json!({
                    "format_family": "archive",
                    "format_name": "ZIP",
                    "arch": "container",
                    "bits": 0,
                    "endianness": "little",
                    "entries_sampled": entries.len(),
                    "total_uncompressed_bytes": total_uncompressed,
                    "zip_slip_warnings": zip_slip,
                    "entries": entries.into_iter().take(100).collect::<Vec<_>>()
                }));
            }
        }
    }

    // AR static library (.a / .lib)
    if data.starts_with(b"!<arch>\n") {
        let mut pos = 8usize;
        let mut members = Vec::new();
        while pos + 60 <= data.len() && members.len() < 200 {
            let hdr = &data[pos..pos + 60];
            if &hdr[58..60] != b"`\n" {
                break;
            }
            let name = String::from_utf8_lossy(&hdr[0..16])
                .trim()
                .trim_end_matches('/')
                .to_string();
            let size_str = String::from_utf8_lossy(&hdr[48..58]).trim().to_string();
            let Ok(sz) = size_str.parse::<usize>() else {
                break;
            };
            members.push(json!({"name": name, "offset": pos + 60, "size": sz}));
            pos = pos + 60 + sz + (sz % 2);
        }
        return Some(json!({
            "format_family": "archive",
            "format_name": "AR Static Library",
            "arch": "container",
            "bits": 0,
            "endianness": "little",
            "members_count": members.len(),
            "members": members.into_iter().take(100).collect::<Vec<_>>()
        }));
    }

    // OLE2 / MSI
    if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return Some(json!({
            "format_family": "archive",
            "format_name": "MSI / OLE2 Compound Document",
            "arch": "container",
            "bits": 0,
            "endianness": "little"
        }));
    }

    // COFF .obj
    if ext == "obj" && data.len() >= 20 {
        let machine = u16::from_le_bytes([data[0], data[1]]);
        if matches!(machine, 0x014C | 0x8664 | 0xAA64) {
            return Some(json!({
                "format_family": "archive",
                "format_name": "COFF Object",
                "arch": match machine { 0x014C => "x86", 0x8664 => "x64", _ => "arm64" },
                "bits": if machine == 0x014C { 32 } else { 64 },
                "endianness": "little",
                "sections_count": u16::from_le_bytes([data[2], data[3]])
            }));
        }
    }

    None
}
