mod analysis;
mod engines;
mod formats;
mod hook;
mod init;
mod mcp_server;
mod storage;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::analysis::diff::diff_binaries;
use crate::analysis::exporter::export_report;
use crate::engines::doctor::{run_doctor, run_doctor_e2e};
use crate::formats::hexdump::read_bytes_hexdump;
use crate::formats::disassemble_layer0;
use crate::init::run_init;
use crate::mcp_server::{handle_tool_call, run_mcp_stdio};
use crate::storage::rexdb::RexDatabase;

#[derive(Parser)]
#[command(name = "thz-rex", version, about = "THZ-REX Reverse Engineering Suite (Pure Rust)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Install embedded Antigravity plugin bundle and binary
    Init {
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Inspect installed engines and external RE backends
    Doctor {
        #[arg(long)]
        e2e: bool,
    },
    /// Run multi-format triage and persist to .rexdb
    Triage {
        path: PathBuf,
        #[arg(long, default_value_t = 50)]
        strings: usize,
    },
    /// Read raw bytes as hex + ASCII + hexdump by file offset or VA
    Hexdump {
        path: PathBuf,
        #[arg(long)]
        offset: Option<usize>,
        #[arg(long)]
        va: Option<String>,
        #[arg(long, default_value_t = 64)]
        length: usize,
    },
    /// Disassemble instructions
    Disasm {
        path: PathBuf,
        #[arg(long, default_value = "x64")]
        arch: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 40)]
        count: usize,
        #[arg(long)]
        address: Option<String>,
    },
    /// Decompile function or bytecode sample
    Decompile {
        path: PathBuf,
        #[arg(long, default_value = "entry0")]
        address: String,
    },
    /// Compare two binaries
    Diff { path_a: PathBuf, path_b: PathBuf },
    /// Export .rexdb report
    Export {
        path: PathBuf,
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List or inspect .rexdb databases
    Db {
        action: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Retrieve cached output by raw_id
    Raw { raw_id: String },
    /// Internal Antigravity PreToolUse safety hook
    Hook { stage: String },
    /// Run MCP JSON-RPC 2.0 stdio server
    Mcp,
}

fn print_json(v: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".to_string())
    );
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Init { dest } => match run_init(dest) {
            Ok(v) => {
                print_json(&v);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Commands::Doctor { e2e } => {
            if e2e {
                let res = run_doctor_e2e();
                let passed = res["e2e"]["passed"].as_bool().unwrap_or(false);
                print_json(&res);
                if passed { 0 } else { 1 }
            } else {
                print_json(&run_doctor());
                0
            }
        }
        Commands::Triage { path, strings } => {
            match handle_tool_call(
                "rex_triage",
                &json!({"path": path.to_string_lossy(), "strings_limit": strings}),
            ) {
                Ok(v) => {
                    print_json(&v);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Commands::Hexdump {
            path,
            offset,
            va,
            length,
        } => match read_bytes_hexdump(&path, offset, va.as_deref(), length) {
            Ok(v) => {
                print_json(&v);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Commands::Disasm {
            path,
            arch,
            offset,
            count,
            address,
        } => match disassemble_layer0(&path, &arch, offset, count, address.as_deref()) {
            Ok(v) => {
                print_json(&v);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Commands::Decompile { path, address } => {
            match handle_tool_call(
                "rex_decompile",
                &json!({"path": path.to_string_lossy(), "address": address}),
            ) {
                Ok(v) => {
                    print_json(&v);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Commands::Diff { path_a, path_b } => match diff_binaries(&path_a, &path_b) {
            Ok(v) => {
                print_json(&v);
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Commands::Export { path, format, out } => match RexDatabase::open_for_sample(&path) {
            Ok(db) => match export_report(&db, &format) {
                Ok(content) => {
                    if let Some(dest) = out {
                        if let Err(e) = std::fs::write(&dest, &content) {
                            eprintln!("{e}");
                            1
                        } else {
                            println!("Exported to {}", dest.display());
                            0
                        }
                    } else {
                        println!("{content}");
                        0
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            },
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Commands::Db {
            action,
            path,
            sha256,
        } => {
            if action == "list" {
                print_json(&json!(RexDatabase::list_samples()));
                0
            } else if let Some(sha) = sha256 {
                match RexDatabase::open_by_sha256(&sha).and_then(|d| d.export_snapshot()) {
                    Ok(v) => {
                        print_json(&v);
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            } else if let Some(p) = path {
                match RexDatabase::open_for_sample(&p).and_then(|d| d.export_snapshot()) {
                    Ok(v) => {
                        print_json(&v);
                        0
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                }
            } else {
                eprintln!("Provide --path or --sha256 for `db show`.");
                1
            }
        }
        Commands::Raw { raw_id } => match RexDatabase::find_cache_globally(&raw_id) {
            Some((_, payload)) => {
                println!("{payload}");
                0
            }
            None => {
                eprintln!("raw_id `{raw_id}` not found.");
                1
            }
        },
        Commands::Hook { stage: _ } => hook::run_hook_stdin(),
        Commands::Mcp => {
            run_mcp_stdio();
            0
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_server::process_request;
    use std::io::Write;
    use tempfile::TempDir;

    fn make_minimal_pe(path: &PathBuf) {
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\x00\x00");
        // COFF: x64 (0x8664), 1 section, opt_size = 240
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        // Optional header PE32+
        let opt = 0x98usize;
        buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        // Section header .text
        let sec = opt + 240;
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x20u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x20u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x1c0u32.to_le_bytes());
        buf[0x1c0..0x1c4].copy_from_slice(&[0x48, 0x31, 0xc0, 0xc3]); // xor rax, rax; ret
        std::fs::write(path, buf).unwrap();
    }

    #[test]
    fn test_formats_hexdump_and_disasm() {
        let dir = TempDir::new().unwrap();
        let pe = dir.path().join("sample.exe");
        make_minimal_pe(&pe);

        let triage = formats::triage_file(&pe, 50).unwrap();
        assert_eq!(triage["format_name"], "PE32+");
        assert_eq!(triage["arch"], "x64");

        let hd = read_bytes_hexdump(&pe, None, Some("0x140001000"), 4).unwrap();
        assert_eq!(hd["raw_hex"], "4831c0c3");
        assert_eq!(hd["file_offset"], 0x1c0);

        let dis = disassemble_layer0(&pe, "x64", 0x1c0, 2, None).unwrap();
        assert_eq!(dis["engine"], "iced-x86");
        assert_eq!(dis["instructions"][0]["instruction"], "xor rax,rax");

        let wasm = dir.path().join("mod.wasm");
        std::fs::write(&wasm, b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00").unwrap();
        let wt = formats::triage_file(&wasm, 50).unwrap();
        assert_eq!(wt["format_family"], "bytecode");

        let fw = dir.path().join("fw.bin");
        let mut fw_bytes = vec![0xffu8; 64];
        fw_bytes.extend_from_slice(b"\x7fELF\x02\x01\x01");
        fw_bytes.extend_from_slice(b"hsqs");
        std::fs::write(&fw, fw_bytes).unwrap();
        let ft = formats::triage_file(&fw, 50).unwrap();
        assert_eq!(ft["format_family"], "firmware");
        assert!(!ft["carved_signatures"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_mcp_and_rexdb_and_hook() {
        let dir = TempDir::new().unwrap();
        std::env::set_var("THZ_REX_HOME", dir.path().join("rex_home"));

        let sample = dir.path().join("target.exe");
        make_minimal_pe(&sample);

        let list_resp = process_request(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
        assert!(tools.iter().any(|t| t["name"] == "rex_hexdump"));

        let tri = handle_tool_call("rex_triage", &json!({"path": sample.to_string_lossy()})).unwrap();
        assert_eq!(tri["format_name"], "PE32+");

        let blocked = hook::evaluate_command(&format!("& \"{}\"", sample.display()));
        assert_eq!(blocked["decision"], "block");

        let allowed = hook::evaluate_command("git status");
        assert_eq!(allowed["decision"], "allow");

        let db = RexDatabase::open_for_sample(&sample).unwrap();
        db.rename_symbol("0x140001000", "entry_fn", "function", Some("int entry_fn(void)")).unwrap();
        db.add_evidence("Entry returns 0", "iced-x86", Some("0x140001000"), Some(0x1c0), Some("4831c0c3"), "high").unwrap();
        let md = export_report(&db, "markdown").unwrap();
        assert!(md.contains("entry_fn"));
        assert!(md.contains("Evidence Ledger"));

        let mut zip_f = std::fs::File::create(dir.path().join("a.zip")).unwrap();
        zip_f.write_all(b"PK\x03\x04").unwrap();
    }
}
