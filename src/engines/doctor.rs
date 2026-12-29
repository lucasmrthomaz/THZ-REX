use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::formats::hexdump::read_bytes_hexdump;
use crate::formats::triage_file;
use crate::hook::evaluate_command;
use crate::storage::rexdb::{get_thz_rex_home, RexDatabase};

pub fn tools_dir() -> PathBuf {
    get_thz_rex_home().join("tools")
}

fn search_in_dir_recursive(dir: &Path, names: &[&str], max_depth: usize) -> Option<String> {
    if max_depth == 0 || !dir.is_dir() {
        return None;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                    if names.iter().any(|&cand| fname.eq_ignore_ascii_case(cand)) {
                        return Some(p.to_string_lossy().to_string());
                    }
                }
            } else if p.is_dir() {
                subdirs.push(p);
            }
        }
        for sub in subdirs {
            if let Some(found) = search_in_dir_recursive(&sub, names, max_depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

pub fn find_binary(names: &[&str]) -> Option<String> {
    // 1. Prioritize AIO local tools directory (~/.thz-rex/tools/)
    let aio = tools_dir();
    if let Some(found) = search_in_dir_recursive(&aio, names, 4) {
        return Some(found);
    }

    // 2. Check PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for &name in names {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand.to_string_lossy().to_string());
                }
            }
        }
    }

    // 3. Check standard user-level tool directories dynamically
    if let Some(home) = dirs::home_dir() {
        let extra = [
            home.join(".dotnet").join("tools"),
            home.join("scoop").join("shims"),
        ];
        for dir in extra {
            for &name in names {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

pub fn find_ghidra_headless() -> Option<String> {
    // Prefer the .bat launcher deterministically: the extensionless
    // `analyzeHeadless` shipped in the same directory is a POSIX shell
    // script that Windows CreateProcess cannot launch, and a single
    // any-match search can return it depending on directory order.
    if let Some(found) = search_in_dir_recursive(&tools_dir().join("ghidra"), &["analyzeHeadless.bat"], 4) {
        return Some(found);
    }
    if let Some(found) = search_in_dir_recursive(&tools_dir().join("ghidra"), &["analyzeHeadless"], 4) {
        return Some(found);
    }
    if let Ok(dir) = std::env::var("GHIDRA_INSTALL_DIR") {
        for name in ["analyzeHeadless.bat", "analyzeHeadless"] {
            let cand = PathBuf::from(&dir).join("support").join(name);
            if cand.is_file() {
                return Some(cand.to_string_lossy().to_string());
            }
        }
    }
    if let Some(home) = dirs::home_dir() {
        let scoop_cand = home
            .join("scoop")
            .join("apps")
            .join("ghidra")
            .join("current")
            .join("support")
            .join("analyzeHeadless.bat");
        if scoop_cand.is_file() {
            return Some(scoop_cand.to_string_lossy().to_string());
        }
    }
    find_binary(&["analyzeHeadless.bat", "analyzeHeadless"])
}

pub fn run_doctor() -> Value {
    let rizin = find_binary(&["rizin.exe", "rizin", "rz.exe", "rz"]);
    let radare2 = find_binary(&["radare2.exe", "radare2", "r2.exe", "r2"]);
    let ghidra = find_ghidra_headless();
    let jadx = find_binary(&["jadx.bat", "jadx.cmd", "jadx"]);
    let ilspycmd = find_binary(&["ilspycmd.exe", "ilspycmd.cmd", "ilspycmd"]);
    let wasm_tools = find_binary(&["wasm-tools.exe", "wasm-tools"]);
    let binwalk = find_binary(&["binwalk.exe", "binwalk"]);
    let objdump = find_binary(&["objdump.exe", "objdump"]);

    let mut recs = Vec::new();
    if rizin.is_none() && radare2.is_none() {
        recs.push("Run `scripts\\setup-backends.ps1` to provision Rizin locally into ~/.thz-rex/tools/.".to_string());
    }
    if ghidra.is_none() {
        recs.push("Run `scripts\\setup-backends.ps1 -Profile full` to provision Ghidra Headless locally.".to_string());
    }

    json!({
        "runtime": "rust-native (zero-python)",
        "version": env!("CARGO_PKG_VERSION"),
        "tools_dir": tools_dir().to_string_lossy().to_string(),
        "layers": {
            "layer0_builtin": {
                "ready": true,
                "engines": ["goblin", "iced-x86", "rusqlite (bundled)", "rex_hexdump", "firmware-carving"],
                "formats": ["PE/PE32+", "ELF32/64", "Mach-O/Fat", "DEX/APK", "JVM", "PYC", "WASM", "Firmware", "ZIP/AR/MSI/NSIS/COFF"]
            },
            "layer1_deep_re": {
                "rizin_or_radare2": rizin.is_some() || radare2.is_some(),
                "ghidra_headless": ghidra.is_some(),
                "binaries": {
                    "rizin": rizin,
                    "radare2": radare2,
                    "ghidra_headless": ghidra
                }
            },
            "layer2_specialists": {
                "jadx": jadx,
                "ilspycmd": ilspycmd,
                "wasm_tools": wasm_tools,
                "binwalk": binwalk,
                "objdump": objdump
            },
            "emulation": {
                "esil_via_r2_or_rizin": rizin.is_some() || radare2.is_some()
            }
        },
        "recommendations": recs
    })
}

fn minimal_elf64_bytes() -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // EI_CLASS = ELFCLASS64
    buf[5] = 1; // EI_DATA = ELFDATA2LSB
    buf[6] = 1; // EI_VERSION = EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // e_entry
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf
}

pub fn run_doctor_e2e() -> Value {
    let mut base = run_doctor();

    let mut triage_ok = false;
    let triage_detail;
    let mut hexdump_ok = false;
    let hexdump_detail;
    let mut rexdb_ok = false;
    let rexdb_detail;

    let temp_dir = std::env::temp_dir().join(format!("thz-rex-doctor-e2e-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);
    let sample_path = temp_dir.join("probe.elf");
    let db_path = temp_dir.join("probe.rexdb");

    if std::fs::write(&sample_path, minimal_elf64_bytes()).is_ok() {
        match triage_file(&sample_path, 10) {
            Ok(v) => {
                triage_ok = v["format_family"] == "native"
                    && v["format_name"].as_str().unwrap_or("").contains("ELF");
                triage_detail = json!({
                    "ok": triage_ok,
                    "format_family": v["format_family"],
                    "format_name": v["format_name"],
                    "arch": v["arch"]
                });
            }
            Err(e) => {
                triage_detail = json!({"ok": false, "error": e});
            }
        }

        match read_bytes_hexdump(&sample_path, Some(0), None, 16) {
            Ok(v) => {
                let raw_hex = v["raw_hex"].as_str().unwrap_or("");
                hexdump_ok = raw_hex.starts_with("7f454c46");
                hexdump_detail = json!({"ok": hexdump_ok, "magic_prefix": &raw_hex[..raw_hex.len().min(8)]});
            }
            Err(e) => {
                hexdump_detail = json!({"ok": false, "error": e});
            }
        }
    } else {
        triage_detail = json!({"ok": false, "error": "failed to write temp ELF64 probe"});
        hexdump_detail = json!({"ok": false, "error": "skipped due to probe write failure"});
    }

    match RexDatabase::new(db_path, "0000000000000000000000000000000000000000000000000000000000000000".to_string()) {
        Ok(db) => {
            let ev = db.add_evidence("doctor e2e probe", "layer0", Some("0x401000"), Some(0), Some("7f454c46"), "high");
            let cached = db.put_cache("doctor-e2e-payload", Some("probe_key"));
            let fetched = db.get_cache("probe_key");
            rexdb_ok = ev.is_ok()
                && cached.is_ok()
                && matches!(fetched, Ok(Some(ref s)) if s == "doctor-e2e-payload");
            rexdb_detail = json!({
                "ok": rexdb_ok,
                "evidence_ok": ev.is_ok(),
                "cache_roundtrip_ok": matches!(fetched, Ok(Some(ref s)) if s == "doctor-e2e-payload")
            });
        }
        Err(e) => {
            rexdb_detail = json!({"ok": false, "error": e});
        }
    }

    let _ = std::fs::remove_dir_all(&temp_dir);

    let blocked = evaluate_command("wine ./sample.exe");
    let allowed = evaluate_command("cargo test");
    let hook_ok = blocked["decision"] == "block" && allowed["decision"] == "allow";
    let hook_detail = json!({
        "ok": hook_ok,
        "blocks_binary_exec": blocked["decision"] == "block",
        "allows_safe_cmd": allowed["decision"] == "allow"
    });

    let all_ok = triage_ok && hexdump_ok && rexdb_ok && hook_ok;
    if let Some(obj) = base.as_object_mut() {
        obj.insert(
            "e2e".to_string(),
            json!({
                "passed": all_ok,
                "checks": {
                    "layer0_triage": triage_detail,
                    "hexdump": hexdump_detail,
                    "rexdb_and_raw_cache": rexdb_detail,
                    "hook_guardrail": hook_detail
                }
            }),
        );
    }
    base
}
