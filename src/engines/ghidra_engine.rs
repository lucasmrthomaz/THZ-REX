use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use super::doctor::find_ghidra_headless;
use super::limited::{run_limited, EngineLimits};
use super::r2_engine::R2Engine;

const GHIDRA_SCRIPT: &str = include_str!("ghidra_scripts/RexDecompile.py");

pub fn decompile_with_ghidra(sample_path: &Path, target_address: &str) -> Value {
    if let Some(headless) = find_ghidra_headless() {
        let tmp_dir = std::env::temp_dir().join(format!("thz_rex_ghidra_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        if fs::create_dir_all(&tmp_dir).is_ok() {
            let script_path = tmp_dir.join("RexDecompile.py");
            let out_json = tmp_dir.join("ghidra_out.json");
            let _ = fs::write(&script_path, GHIDRA_SCRIPT);
            let mut cmd = Command::new(&headless);
            cmd.arg(&tmp_dir)
                .arg("RexProj")
                .arg("-import")
                .arg(sample_path)
                .arg("-scriptPath")
                .arg(&tmp_dir)
                .arg("-postScript")
                .arg("RexDecompile.py")
                .arg(target_address)
                .arg(&out_json)
                .arg("-deleteProject");
            let out = run_limited(&mut cmd, EngineLimits::ghidra());
            if out_json.is_file() {
                if let Ok(raw) = fs::read_to_string(&out_json) {
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(&raw) {
                        if let Some(obj) = parsed.as_object_mut() {
                            obj.insert("engine".to_string(), json!("ghidra_headless"));
                        }
                        let _ = fs::remove_dir_all(&tmp_dir);
                        return parsed;
                    }
                }
            }
            let (error, stderr_tail) = match &out {
                Ok(o) => {
                    let s = String::from_utf8_lossy(&o.stderr).to_string();
                    let tail = s.chars().rev().take(800).collect::<String>().chars().rev().collect::<String>();
                    (
                        "Ghidra headless ran but did not produce output JSON.".to_string(),
                        tail,
                    )
                }
                Err(e) => (format!("Ghidra headless {e}."), String::new()),
            };
            let _ = fs::remove_dir_all(&tmp_dir);
            return json!({
                "engine": "ghidra_headless",
                "error": error,
                "stderr_tail": stderr_tail
            });
        }
    }

    let r2 = R2Engine::new();
    if r2.available() {
        if let Ok(mut res) = r2.decompile(sample_path, target_address) {
            if let Some(obj) = res.as_object_mut() {
                obj.insert(
                    "note".to_string(),
                    json!("Ghidra Headless not installed; used Rizin/Radare2 fallback."),
                );
            }
            return res;
        }
    }

    json!({
        "engine": "none",
        "error": "Neither Ghidra Headless nor Rizin/Radare2 is available for native decompilation."
    })
}
