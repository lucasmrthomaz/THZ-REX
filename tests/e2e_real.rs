use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_thz-rex")
}

fn minimal_elf64(entry: u64, extra_str: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(extra_str);
    buf
}

fn parse_json_stdout(out: &std::process::Output) -> Value {
    let s = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&s).unwrap_or_else(|e| {
        panic!(
            "Invalid JSON stdout ({e}):\nstdout:\n{s}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn test_doctor_e2e_passes() {
    let tmp = TempDir::new().unwrap();
    let out = Command::new(bin())
        .args(["doctor", "--e2e"])
        .env("THZ_REX_HOME", tmp.path().join("rex_home"))
        .output()
        .expect("failed to execute thz-rex doctor --e2e");

    assert!(
        out.status.success(),
        "doctor --e2e exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_json_stdout(&out);
    assert_eq!(v["e2e"]["passed"], Value::Bool(true));
    assert_eq!(v["e2e"]["checks"]["layer0_triage"]["ok"], Value::Bool(true));
    assert_eq!(v["e2e"]["checks"]["hexdump"]["ok"], Value::Bool(true));
    assert_eq!(v["e2e"]["checks"]["rexdb_and_raw_cache"]["ok"], Value::Bool(true));
    assert_eq!(v["e2e"]["checks"]["hook_guardrail"]["ok"], Value::Bool(true));
}

#[test]
fn test_init_portable_bundle() {
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("thz-rex-plugin");

    let out = Command::new(bin())
        .arg("init")
        .arg("--dest")
        .arg(&dest)
        .output()
        .expect("failed to execute thz-rex init");

    assert!(
        out.status.success(),
        "init exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_json_stdout(&out);
    assert_eq!(v["status"], "ok");

    let expected_files = [
        "plugin.json",
        "hooks.json",
        "mcp_config.json",
        "rules/AGENTS.md",
        "agents/rex-triager.md",
        "agents/rex-decompiler.md",
        "skills/rex-core/SKILL.md",
        "skills/rex-triage/SKILL.md",
        "skills/rex-deep-re/SKILL.md",
        "skills/rex-diff/SKILL.md",
        "skills/rex-bytecode/SKILL.md",
        "skills/rex-firmware/SKILL.md",
        "assets/logo.svg",
    ];
    for rel in expected_files {
        assert!(dest.join(rel).is_file(), "missing installed file: {rel}");
    }

    let bin_name = if cfg!(windows) { "thz-rex.exe" } else { "thz-rex" };
    assert!(dest.join("bin").join(bin_name).is_file(), "missing installed binary");

    let mcp_cfg = fs::read_to_string(dest.join("mcp_config.json")).unwrap();
    let hooks_cfg = fs::read_to_string(dest.join("hooks.json")).unwrap();
    assert!(
        !mcp_cfg.contains("C:\\Users\\lucas") && !hooks_cfg.contains("C:\\Users\\lucas"),
        "generated configs must not contain hardcoded usernames"
    );
    if cfg!(windows) {
        assert!(mcp_cfg.contains("%USERPROFILE%"));
    } else {
        assert!(mcp_cfg.contains("$HOME"));
    }

    let agents_md = fs::read_to_string(dest.join("rules/AGENTS.md")).unwrap();
    assert!(!agents_md.contains("opencode_run"));
}

#[test]
fn test_triage_hexdump_diff_real_fixtures() {
    let tmp = TempDir::new().unwrap();
    let rex_home = tmp.path().join("rex_home");

    let elf_a = tmp.path().join("a.elf");
    let elf_b = tmp.path().join("b.elf");
    fs::write(&elf_a, minimal_elf64(0x401000, b"\x00THZ_STRING_ALPHA\x00")).unwrap();
    fs::write(&elf_b, minimal_elf64(0x402000, b"\x00THZ_STRING_BETA\x00")).unwrap();

    let triage_out = Command::new(bin())
        .arg("triage")
        .arg(&elf_a)
        .env("THZ_REX_HOME", &rex_home)
        .output()
        .expect("triage failed");
    assert!(triage_out.status.success());
    let triage_v = parse_json_stdout(&triage_out);
    assert_eq!(triage_v["format_family"], "native");
    assert!(triage_v["format_name"].as_str().unwrap_or("").contains("ELF"));

    let hd_out = Command::new(bin())
        .args(["hexdump"])
        .arg(&elf_a)
        .args(["--offset", "0", "--length", "16"])
        .env("THZ_REX_HOME", &rex_home)
        .output()
        .expect("hexdump failed");
    assert!(hd_out.status.success());
    let hd_v = parse_json_stdout(&hd_out);
    assert!(hd_v["raw_hex"].as_str().unwrap_or("").starts_with("7f454c46"));

    let diff_out = Command::new(bin())
        .arg("diff")
        .arg(&elf_a)
        .arg(&elf_b)
        .env("THZ_REX_HOME", &rex_home)
        .output()
        .expect("diff failed");
    assert!(diff_out.status.success());
    let diff_v = parse_json_stdout(&diff_out);
    assert!(diff_v.get("sha256_a").is_some() || diff_v.get("sample_a").is_some() || diff_v.is_object());

    // Verify minimal ZIP fixture also triages cleanly as archive
    let zip_path = tmp.path().join("sample.zip");
    {
        let f = fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("hello.txt", opts).unwrap();
        zw.write_all(b"hello thz-rex").unwrap();
        zw.finish().unwrap();
    }
    let zip_out = Command::new(bin())
        .arg("triage")
        .arg(&zip_path)
        .env("THZ_REX_HOME", &rex_home)
        .output()
        .expect("zip triage failed");
    assert!(zip_out.status.success());
    let zip_v = parse_json_stdout(&zip_out);
    assert_eq!(zip_v["format_family"], "archive");
}

fn run_hook_stdin(payload: Value, rex_home: &Path) -> std::process::Output {
    let mut child = Command::new(bin())
        .args(["hook", "pre-tool"])
        .env("THZ_REX_HOME", rex_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn hook pre-tool");

    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.to_string().as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn test_hook_pre_tool_guardrail() {
    let tmp = TempDir::new().unwrap();
    let rex_home = tmp.path().join("rex_home");

    let blocked = run_hook_stdin(
        json!({
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "cmd /c malware.exe --run"}
        }),
        &rex_home,
    );
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("THZ-REX Safety Guardrail"));

    let allowed = run_hook_stdin(
        json!({
            "tool_name": "run_command",
            "tool_input": {"CommandLine": "cargo test"}
        }),
        &rex_home,
    );
    assert_eq!(allowed.status.code(), Some(0));
}

#[test]
fn test_mcp_stdio_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let mut child = Command::new(bin())
        .arg("mcp")
        .env("THZ_REX_HOME", tmp.path().join("rex_home"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn thz-rex mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "e2e-test", "version": "0.1"}
        }
    });
    writeln!(stdin, "{}", init_req).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp["result"]["serverInfo"]["name"].is_string());

    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "rex_doctor",
            "arguments": {"e2e": true}
        }
    });
    writeln!(stdin, "{}", call_req).unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let call_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(call_resp["id"], 2);
    let text = call_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("missing tool content text");
    let doctor_val: Value = serde_json::from_str(text).unwrap();
    assert_eq!(doctor_val["e2e"]["passed"], Value::Bool(true));

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
