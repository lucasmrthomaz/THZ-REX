use std::fs::File;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use zip::ZipArchive;

use crate::engines::doctor::find_binary;
use crate::engines::limited::{run_limited, EngineLimits};

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn triage_bytecode(path: &Path, data: &[u8]) -> Option<Value> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    // Android DEX
    if data.len() >= 112 && &data[0..4] == b"dex\n" && data[7] == 0 {
        let ver = String::from_utf8_lossy(&data[4..7]).to_string();
        return Some(json!({
            "format_family": "bytecode",
            "format_name": format!("Android DEX (v{ver})"),
            "arch": "dalvik",
            "bits": 32,
            "endianness": if u32_le(data, 40) == 0x12345678 { "little" } else { "big" },
            "declared_size": u32_le(data, 32),
            "string_ids_count": u32_le(data, 56),
            "type_ids_count": u32_le(data, 64),
            "method_ids_count": u32_le(data, 88),
            "class_defs_count": u32_le(data, 96)
        }));
    }

    // Android APK
    if ext == "apk" && data.starts_with(b"PK\x03\x04") {
        if let Ok(file) = File::open(path) {
            if let Ok(mut archive) = ZipArchive::new(file) {
                let mut dex_files = Vec::new();
                let mut native_libs = Vec::new();
                let mut has_manifest = false;
                let total = archive.len();
                for i in 0..total.min(1000) {
                    if let Ok(entry) = archive.by_index(i) {
                        let name = entry.name().to_string();
                        if name == "AndroidManifest.xml" {
                            has_manifest = true;
                        } else if name.ends_with(".dex") {
                            dex_files.push(name);
                        } else if name.starts_with("lib/") && name.ends_with(".so") {
                            native_libs.push(name);
                        }
                    }
                }
                return Some(json!({
                    "format_family": "bytecode",
                    "format_name": "Android APK",
                    "arch": "dalvik+native",
                    "bits": 32,
                    "endianness": "little",
                    "has_android_manifest": has_manifest,
                    "dex_files": dex_files,
                    "native_libraries": native_libs.into_iter().take(100).collect::<Vec<_>>(),
                    "total_zip_entries": total
                }));
            }
        }
    }

    // JVM .class / .jar
    if ext == "class" && data.len() >= 10 && &data[0..4] == b"\xca\xfe\xba\xbe" {
        let minor = u16_be(data, 4);
        let major = u16_be(data, 6);
        let cp_count = u16_be(data, 8);
        return Some(json!({
            "format_family": "bytecode",
            "format_name": "JVM Class",
            "arch": "jvm",
            "bits": 32,
            "endianness": "big",
            "classfile_version": format!("{major}.{minor}"),
            "constant_pool_count": cp_count
        }));
    }
    if ext == "jar" && data.starts_with(b"PK\x03\x04") {
        if let Ok(file) = File::open(path) {
            if let Ok(mut archive) = ZipArchive::new(file) {
                let mut classes = Vec::new();
                for i in 0..archive.len().min(500) {
                    if let Ok(entry) = archive.by_index(i) {
                        if entry.name().ends_with(".class") {
                            classes.push(entry.name().to_string());
                        }
                    }
                }
                return Some(json!({
                    "format_family": "bytecode",
                    "format_name": "JVM JAR",
                    "arch": "jvm",
                    "bits": 32,
                    "endianness": "big",
                    "class_count": classes.len(),
                    "classes_sample": classes.into_iter().take(100).collect::<Vec<_>>()
                }));
            }
        }
    }

    // Python .pyc
    if ext == "pyc" && data.len() >= 16 {
        return Some(json!({
            "format_family": "bytecode",
            "format_name": "Python .pyc",
            "arch": "cpython_vm",
            "bits": 32,
            "endianness": "little",
            "pyc_magic": u16_le(data, 0),
            "bitfield_flags": format!("0x{:x}", u32_le(data, 4))
        }));
    }

    // WebAssembly .wasm
    if data.len() >= 8 && &data[0..4] == b"\x00asm" {
        let version = u32_le(data, 4);
        let mut pos = 8usize;
        let mut sections = Vec::new();
        while pos < data.len() {
            let sec_id = data[pos];
            pos += 1;
            let mut sec_len = 0usize;
            let mut shift = 0u32;
            while pos < data.len() {
                let b = data[pos];
                pos += 1;
                sec_len |= ((b & 0x7f) as usize) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            let sec_name = match sec_id {
                0 => "custom",
                1 => "type",
                2 => "import",
                3 => "function",
                4 => "table",
                5 => "memory",
                6 => "global",
                7 => "export",
                8 => "start",
                9 => "element",
                10 => "code",
                11 => "data",
                12 => "datacount",
                _ => "unknown",
            };
            sections.push(json!({"id": sec_id, "name": sec_name, "offset": pos, "size": sec_len}));
            pos = pos.saturating_add(sec_len);
        }
        return Some(json!({
            "format_family": "bytecode",
            "format_name": format!("WebAssembly v{version}"),
            "arch": "wasm32",
            "bits": 32,
            "endianness": "little",
            "sections": sections
        }));
    }

    None
}

pub fn decompile_bytecode(path: &Path, format_name: &str) -> Value {
    let lower = format_name.to_lowercase();
    if lower.contains(".net") || lower.contains("clr") {
        if let Some(ilspy) = find_binary(&["ilspycmd", "ilspycmd.exe", "ilspycmd.cmd"]) {
            let mut cmd = Command::new(&ilspy);
            cmd.arg(path);
            match run_limited(&mut cmd, EngineLimits::ilspy()) {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout).to_string();
                    let code = if text.trim().is_empty() {
                        String::from_utf8_lossy(&out.stderr).to_string()
                    } else {
                        text
                    };
                    return json!({"engine": "ilspycmd", "code": code});
                }
                Err(e) => {
                    return json!({"engine": "ilspycmd", "error": format!("ilspycmd {e}.")});
                }
            }
        }
        return json!({"engine": "none", "error": "ilspycmd not found. Run setup-backends or install ilspycmd."});
    }

    if lower.contains("apk") || lower.contains("dex") {
        if let Some(jadx) = find_binary(&["jadx", "jadx.bat", "jadx.cmd"]) {
            let tmp = std::env::temp_dir().join(format!("thz_rex_jadx_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            let mut cmd = Command::new(&jadx);
            cmd.args(["-d", &tmp.to_string_lossy(), "--no-res"]).arg(path);
            if let Err(e) = run_limited(&mut cmd, EngineLimits::jadx()) {
                let _ = std::fs::remove_dir_all(&tmp);
                return json!({"engine": "jadx", "error": format!("jadx {e}.")});
            }
            let mut previews = Vec::new();
            let mut count = 0usize;
            if let Ok(entries) = walk_java(&tmp) {
                count = entries.len();
                for jf in entries.into_iter().take(10) {
                    if let Ok(src) = std::fs::read_to_string(&jf) {
                        let preview: String = src.chars().take(2000).collect();
                        previews.push(format!("// === {} ===\n{preview}", jf.display()));
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
            return json!({
                "engine": "jadx",
                "total_java_files": count,
                "code": if previews.is_empty() { "No Java files emitted by jadx.".to_string() } else { previews.join("\n\n") }
            });
        }
        return json!({"engine": "none", "error": "jadx not found. Run setup-backends to install jadx."});
    }

    json!({"engine": "none", "error": format!("No dedicated bytecode decompiler for {format_name}.")})
}

fn walk_java(dir: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            out.extend(walk_java(&p)?);
        } else if p.extension().and_then(|e| e.to_str()) == Some("java") {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}
