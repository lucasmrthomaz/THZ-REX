use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

const EMBEDDED_FILES: &[(&str, &str)] = &[
    ("plugin.json", include_str!("../plugin/plugin.json")),
    ("assets/logo.svg", include_str!("../plugin/assets/logo.svg")),
    ("rules/AGENTS.md", include_str!("../plugin/rules/AGENTS.md")),
    (
        "agents/rex-triager.md",
        include_str!("../plugin/agents/rex-triager.md"),
    ),
    (
        "agents/rex-decompiler.md",
        include_str!("../plugin/agents/rex-decompiler.md"),
    ),
    (
        "skills/rex-core/SKILL.md",
        include_str!("../plugin/skills/rex-core/SKILL.md"),
    ),
    (
        "skills/rex-triage/SKILL.md",
        include_str!("../plugin/skills/rex-triage/SKILL.md"),
    ),
    (
        "skills/rex-deep-re/SKILL.md",
        include_str!("../plugin/skills/rex-deep-re/SKILL.md"),
    ),
    (
        "skills/rex-diff/SKILL.md",
        include_str!("../plugin/skills/rex-diff/SKILL.md"),
    ),
    (
        "skills/rex-bytecode/SKILL.md",
        include_str!("../plugin/skills/rex-bytecode/SKILL.md"),
    ),
    (
        "skills/rex-firmware/SKILL.md",
        include_str!("../plugin/skills/rex-firmware/SKILL.md"),
    ),
];

pub fn default_plugin_dest() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("thz-rex")
}

fn hooks_json_for_os() -> String {
    let command = if cfg!(windows) {
        "bin\\thz-rex.exe hook pre-tool"
    } else {
        "bin/thz-rex hook pre-tool"
    };
    let doc = json!({
        "thz-rex-safety": {
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": command,
                            "timeout": 5
                        }
                    ]
                }
            ]
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

fn mcp_config_json_for_os() -> String {
    let doc = if cfg!(windows) {
        json!({
            "mcpServers": {
                "thz-rex": {
                    "command": "cmd",
                    "args": [
                        "/c",
                        "%USERPROFILE%\\.gemini\\config\\plugins\\thz-rex\\bin\\thz-rex.exe",
                        "mcp"
                    ]
                }
            }
        })
    } else {
        json!({
            "mcpServers": {
                "thz-rex": {
                    "command": "sh",
                    "args": [
                        "-c",
                        "exec \"$HOME/.gemini/config/plugins/thz-rex/bin/thz-rex\" mcp"
                    ]
                }
            }
        })
    };
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

fn write_bundle_file(root: &Path, rel: &str, contents: &str) -> Result<(), String> {
    let target = root.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create dir {}: {e}", parent.display()))?;
    }
    fs::write(&target, contents)
        .map_err(|e| format!("Failed to write {}: {e}", target.display()))
}

fn files_identical(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::read(a), fs::read(b)) {
        (Ok(ba), Ok(bb)) => ba == bb,
        _ => false,
    }
}

pub fn run_init(dest: Option<PathBuf>) -> Result<Value, String> {
    let dest_root = dest.unwrap_or_else(default_plugin_dest);
    fs::create_dir_all(&dest_root)
        .map_err(|e| format!("Failed to create {}: {e}", dest_root.display()))?;

    let mut warnings: Vec<String> = Vec::new();
    let mut files_written: Vec<String> = Vec::new();

    // Remove legacy v0.1 Python .venv if present.
    let legacy_venv = dest_root.join(".venv");
    if legacy_venv.exists() {
        if let Err(e) = fs::remove_dir_all(&legacy_venv) {
            warnings.push(format!(
                "Could not remove legacy .venv ({}): {e}",
                legacy_venv.display()
            ));
        }
    }

    for (rel, content) in EMBEDDED_FILES {
        write_bundle_file(&dest_root, rel, content)?;
        files_written.push((*rel).to_string());
    }

    let hooks_content = hooks_json_for_os();
    write_bundle_file(&dest_root, "hooks.json", &hooks_content)?;
    files_written.push("hooks.json".to_string());

    let mcp_content = mcp_config_json_for_os();
    write_bundle_file(&dest_root, "mcp_config.json", &mcp_content)?;
    files_written.push("mcp_config.json".to_string());

    let bin_name = if cfg!(windows) {
        "thz-rex.exe"
    } else {
        "thz-rex"
    };
    let bin_dir = dest_root.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("Failed to create {}: {e}", bin_dir.display()))?;
    let dest_bin = bin_dir.join(bin_name);

    let current_exe =
        std::env::current_exe().map_err(|e| format!("Failed to locate current_exe: {e}"))?;
    if !files_identical(&current_exe, &dest_bin) {
        if let Err(e) = fs::copy(&current_exe, &dest_bin) {
            warnings.push(format!(
                "Could not overwrite running {} (close active MCP server to update binary): {e}",
                dest_bin.display()
            ));
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&dest_bin) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o755);
                    let _ = fs::set_permissions(&dest_bin, perms);
                }
            }
            files_written.push(format!("bin/{bin_name}"));
        }
    }

    Ok(json!({
        "status": "ok",
        "installed_dir": dest_root.to_string_lossy().to_string(),
        "binary": dest_bin.to_string_lossy().to_string(),
        "files_written": files_written,
        "warnings": warnings
    }))
}
