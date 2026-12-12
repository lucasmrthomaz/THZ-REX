use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::storage::rexdb::get_thz_rex_home;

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
    if let Some(found) = search_in_dir_recursive(&tools_dir().join("ghidra"), &["analyzeHeadless.bat", "analyzeHeadless"], 4) {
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
