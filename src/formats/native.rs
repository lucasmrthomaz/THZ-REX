use goblin::elf::program_header::{PT_GNU_RELRO, PT_GNU_STACK};
use goblin::mach::Mach;
use goblin::Object;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde_json::{json, Value};

use super::metrics::{detect_packer_hints, shannon_entropy};

pub fn triage_native(data: &[u8], global_entropy: f64) -> Option<Value> {
    match Object::parse(data).ok()? {
        Object::PE(pe) => {
            let is_64 = pe.is_64;
            let arch = match pe.header.coff_header.machine {
                0x014C => "x86",
                0x8664 => "x64",
                0x01C0 => "arm",
                0x01C4 => "arm_thumb2",
                0xAA64 => "arm64",
                other => return Some(json!({"format_family":"native","format_name":"PE","arch":format!("machine_0x{other:x}")})),
            };
            let is_dotnet = pe
                .header
                .optional_header
                .and_then(|opt| opt.data_directories.get_clr_runtime_header().cloned())
                .map(|d| d.virtual_address > 0 && d.size > 0)
                .unwrap_or(false);

            let mut sec_names = Vec::new();
            let mut sections = Vec::new();
            for s in &pe.sections {
                let name = String::from_utf8_lossy(&s.name)
                    .trim_end_matches('\0')
                    .to_string();
                sec_names.push(name.clone());
                let raw_off = s.pointer_to_raw_data as usize;
                let raw_sz = s.size_of_raw_data as usize;
                let slice = if raw_off < data.len() {
                    &data[raw_off..raw_off.saturating_add(raw_sz).min(data.len())]
                } else {
                    &[]
                };
                sections.push(json!({
                    "name": name,
                    "va": format!("0x{:x}", s.virtual_address),
                    "virtual_size": s.virtual_size,
                    "raw_offset": raw_off,
                    "raw_size": raw_sz,
                    "entropy": shannon_entropy(slice),
                    "characteristics": format!("0x{:x}", s.characteristics)
                }));
            }

            let mut imports_by_dll: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            for imp in &pe.imports {
                imports_by_dll
                    .entry(imp.dll.to_string())
                    .or_default()
                    .push(imp.name.to_string());
            }
            let imports: Vec<Value> = imports_by_dll
                .into_iter()
                .take(40)
                .map(|(dll, funcs)| json!({"dll": dll, "functions": funcs.into_iter().take(50).collect::<Vec<_>>()}))
                .collect();
            let exports: Vec<String> = pe
                .exports
                .iter()
                .take(100)
                .filter_map(|e| e.name.map(|n| n.to_string()))
                .collect();

            let image_base = pe.image_base as u64;
            let entry_rva = pe
                .header
                .optional_header
                .map(|o| o.standard_fields.address_of_entry_point)
                .unwrap_or(0);

            Some(json!({
                "format_family": if is_dotnet { "bytecode" } else { "native" },
                "format_name": if is_dotnet { "PE/.NET (CLR)" } else if is_64 { "PE32+" } else { "PE32" },
                "arch": arch,
                "bits": if is_64 { 64 } else { 32 },
                "endianness": "little",
                "image_base": format!("0x{image_base:x}"),
                "entry_rva": format!("0x{entry_rva:x}"),
                "entry_point": format!("0x{:x}", image_base + entry_rva as u64),
                "is_dotnet": is_dotnet,
                "sections": sections,
                "imports": imports,
                "exports": exports,
                "packer_hints": detect_packer_hints(data, &sec_names, global_entropy)
            }))
        }
        Object::Elf(elf) => {
            let bits = if elf.is_64 { 64 } else { 32 };
            let arch = match elf.header.e_machine {
                3 => "x86",
                8 => "mips",
                20 => "ppc",
                21 => "ppc64",
                40 => "arm",
                62 => "x64",
                183 => "arm64",
                243 => "riscv",
                _ => "unknown",
            };
            let mut sec_names = Vec::new();
            let mut sections = Vec::new();
            for sh in &elf.section_headers {
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
                sec_names.push(name.clone());
                let off = sh.sh_offset as usize;
                let sz = sh.sh_size as usize;
                let slice = if sh.sh_type != 8 && off < data.len() {
                    &data[off..off.saturating_add(sz).min(data.len())]
                } else {
                    &[]
                };
                sections.push(json!({
                    "name": name,
                    "va": format!("0x{:x}", sh.sh_addr),
                    "raw_offset": off,
                    "raw_size": sz,
                    "flags": format!("0x{:x}", sh.sh_flags),
                    "entropy": shannon_entropy(slice)
                }));
            }
            let mut nx = false;
            let mut relro = false;
            for ph in &elf.program_headers {
                if ph.p_type == PT_GNU_STACK {
                    nx = (ph.p_flags & 1) == 0;
                } else if ph.p_type == PT_GNU_RELRO {
                    relro = true;
                }
            }
            Some(json!({
                "format_family": "native",
                "format_name": format!("ELF{bits}"),
                "arch": arch,
                "bits": bits,
                "endianness": if elf.little_endian { "little" } else { "big" },
                "entry_point": format!("0x{:x}", elf.entry),
                "hardening": {
                    "nx": nx,
                    "relro": relro,
                    "pie": elf.header.e_type == 3
                },
                "sections": sections,
                "packer_hints": detect_packer_hints(data, &sec_names, global_entropy)
            }))
        }
        Object::Mach(mach) => match mach {
            Mach::Fat(fat) => {
                let slices: Vec<Value> = fat
                    .arches()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| json!({"cputype": a.cputype, "offset": a.offset, "size": a.size}))
                    .collect();
                Some(json!({
                    "format_family": "native",
                    "format_name": "Mach-O Fat Universal",
                    "arch": "universal",
                    "bits": 64,
                    "endianness": "mixed",
                    "slices": slices
                }))
            }
            Mach::Binary(m) => {
                let bits = if m.is_64 { 64 } else { 32 };
                let arch = match m.header.cputype {
                    7 => "x86",
                    0x01000007 => "x64",
                    12 => "arm",
                    0x0100000C => "arm64",
                    _ => "unknown",
                };
                Some(json!({
                    "format_family": "native",
                    "format_name": format!("Mach-O {bits}"),
                    "arch": arch,
                    "bits": bits,
                    "endianness": if m.little_endian { "little" } else { "big" },
                    "ncmds": m.header.ncmds,
                    "packer_hints": detect_packer_hints(data, &[], global_entropy)
                }))
            }
        },
        _ => None,
    }
}

/// Translate a virtual address (VA or RVA) to file offset using PE or ELF section tables.
pub fn va_to_file_offset(data: &[u8], va: u64) -> Option<usize> {
    match Object::parse(data).ok()? {
        Object::PE(pe) => {
            let base = pe.image_base as u64;
            let rva = if va >= base { va - base } else { va };
            for s in &pe.sections {
                let start = s.virtual_address as u64;
                let span = (s.virtual_size.max(s.size_of_raw_data)) as u64;
                if rva >= start && rva < start + span {
                    let off = (rva - start) + s.pointer_to_raw_data as u64;
                    if (off as usize) < data.len() {
                        return Some(off as usize);
                    }
                }
            }
            None
        }
        Object::Elf(elf) => {
            for sh in &elf.section_headers {
                if sh.sh_addr > 0 && va >= sh.sh_addr && va < sh.sh_addr + sh.sh_size {
                    let off = (va - sh.sh_addr) + sh.sh_offset;
                    if (off as usize) < data.len() {
                        return Some(off as usize);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

pub fn disassemble_x86(
    data: &[u8],
    bits: u32,
    offset: usize,
    base_va: u64,
    count: usize,
) -> Vec<Value> {
    if offset >= data.len() {
        return Vec::new();
    }
    let slice = &data[offset..data.len().min(offset + count.saturating_mul(15).max(64))];
    let bitness = if bits == 32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, slice, base_va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut insn = iced_x86::Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() && out.len() < count {
        decoder.decode_out(&mut insn);
        let mut text = String::new();
        formatter.format(&insn, &mut text);
        let rel = (insn.ip() - base_va) as usize;
        let len = insn.len();
        let bytes_hex = if rel + len <= slice.len() {
            hex::encode(&slice[rel..rel + len])
        } else {
            String::new()
        };
        out.push(json!({
            "address": format!("0x{:x}", insn.ip()),
            "bytes": bytes_hex,
            "instruction": text
        }));
    }
    out
}
