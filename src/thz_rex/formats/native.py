"""Family 1: Native binary adapters (PE, ELF, Mach-O) in pure Python + optional Layer 0 libs."""

from __future__ import annotations

import importlib.util
import struct
from pathlib import Path
from typing import Any

from .base import FormatAdapter
from .metrics import detect_packer_hints, shannon_entropy

_PE_MACHINE_MAP = {
    0x014C: ("x86", 32),
    0x8664: ("x64", 64),
    0x01C0: ("arm", 32),
    0x01C4: ("arm_thumb2", 32),
    0xAA64: ("arm64", 64),
}

_ELF_MACHINE_MAP = {
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    62: "x64",
    183: "arm64",
    243: "riscv",
}

_MACHO_CPU_MAP = {
    7: ("x86", 32),
    0x01000007: ("x64", 64),
    12: ("arm", 32),
    0x0100000C: ("arm64", 64),
    18: ("ppc", 32),
    0x01000012: ("ppc64", 64),
}


class PEAdapter(FormatAdapter):
    family = "native"
    name = "PE"
    priority = 10

    def can_handle(self, path: Path, header: bytes) -> bool:
        if len(header) < 64 or header[:2] != b"MZ":
            return False
        pe_off = struct.unpack_from("<I", header, 0x3C)[0]
        return pe_off + 4 <= len(header) and header[pe_off : pe_off + 4] == b"PE\x00\x00"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        coff_off = pe_off + 4
        machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, coff_off
        )
        arch, bits = _PE_MACHINE_MAP.get(machine, (f"machine_0x{machine:x}", 32))
        opt_off = coff_off + 20
        opt_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
        is_pe32_plus = opt_magic == 0x20B
        if is_pe32_plus:
            bits = 64

        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_off + 20 <= len(data) else 0
        image_base = (
            struct.unpack_from("<Q", data, opt_off + 24)[0]
            if is_pe32_plus and opt_off + 32 <= len(data)
            else (struct.unpack_from("<I", data, opt_off + 28)[0] if opt_off + 32 <= len(data) else 0)
        )

        # Check CLR (.NET) data directory (index 14)
        dd_offset = opt_off + (112 if is_pe32_plus else 96)
        is_dotnet = False
        if dd_offset + 15 * 8 <= opt_off + opt_size and dd_offset + 15 * 8 <= len(data):
            clr_rva, clr_sz = struct.unpack_from("<II", data, dd_offset + 14 * 8)
            is_dotnet = clr_rva > 0 and clr_sz > 0

        sec_off = opt_off + opt_size
        sections: list[dict[str, Any]] = []
        for idx in range(num_sections):
            off = sec_off + idx * 40
            if off + 40 > len(data):
                break
            raw_name, vsize, va, raw_sz, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
                "<8sIIIIIIHHI", data, off
            )
            name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            sec_bytes = data[raw_ptr : raw_ptr + raw_sz] if raw_ptr < len(data) else b""
            sections.append(
                {
                    "name": name,
                    "va": hex(va),
                    "virtual_size": vsize,
                    "raw_offset": raw_ptr,
                    "raw_size": raw_sz,
                    "entropy": shannon_entropy(sec_bytes),
                    "characteristics": hex(sec_chars),
                }
            )

        imports: list[dict[str, Any]] = []
        exports: list[str] = []
        if importlib.util.find_spec("pefile") is not None:
            try:
                import pefile  # type: ignore

                pe = pefile.PE(data=data, fast_load=False)
                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT[:40]:
                        dll = entry.dll.decode("utf-8", errors="replace") if entry.dll else "unknown"
                        funcs = [
                            (imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}")
                            for imp in entry.imports[:50]
                        ]
                        imports.append({"dll": dll, "functions": funcs})
                if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                    exports = [
                        (exp.name.decode("utf-8", errors="replace") if exp.name else f"ord_{exp.ordinal}")
                        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:100]
                    ]
                pe.close()
            except Exception:
                pass

        return {
            "format_family": "bytecode" if is_dotnet else self.family,
            "format_name": "PE/.NET (CLR)" if is_dotnet else ("PE32+" if is_pe32_plus else "PE32"),
            "arch": arch,
            "bits": bits,
            "endianness": "little",
            "entry_point": hex(image_base + entry_rva),
            "entry_rva": hex(entry_rva),
            "image_base": hex(image_base),
            "characteristics": hex(characteristics),
            "timestamp": timestamp,
            "is_dotnet": is_dotnet,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "packer_hints": detect_packer_hints(data, [s["name"] for s in sections]),
        }


class ELFAdapter(FormatAdapter):
    family = "native"
    name = "ELF"
    priority = 11

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 52 and header[:4] == b"\x7fELF"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        ei_class = data[4]
        ei_data = data[5]
        bits = 64 if ei_class == 2 else 32
        endian_char = "<" if ei_data == 1 else ">"
        endianness = "little" if ei_data == 1 else "big"

        e_type, e_machine = struct.unpack_from(f"{endian_char}HH", data, 16)
        arch = _ELF_MACHINE_MAP.get(e_machine, f"machine_{e_machine}")

        if bits == 64:
            e_entry, e_phoff, e_shoff = struct.unpack_from(f"{endian_char}QQQ", data, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{endian_char}HHHHH", data, 54
            )
        else:
            e_entry, e_phoff, e_shoff = struct.unpack_from(f"{endian_char}III", data, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{endian_char}HHHHH", data, 42
            )

        shstr_data = b""
        if e_shoff and e_shnum > e_shstrndx and e_shentsize >= 40:
            str_hdr_off = e_shoff + e_shstrndx * e_shentsize
            if str_hdr_off + e_shentsize <= len(data):
                if bits == 64:
                    _, _, _, _, str_off, str_sz = struct.unpack_from(f"{endian_char}IIQQQQ", data, str_hdr_off)
                else:
                    _, _, _, _, str_off, str_sz = struct.unpack_from(f"{endian_char}IIIIII", data, str_hdr_off)
                shstr_data = data[str_off : str_off + str_sz]

        sections: list[dict[str, Any]] = []
        for idx in range(min(e_shnum, 128)):
            off = e_shoff + idx * e_shentsize
            if off + e_shentsize > len(data):
                break
            if bits == 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian_char}IIQQQQ", data, off
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    f"{endian_char}IIIIII", data, off
                )
            name = ""
            if sh_name < len(shstr_data):
                name = shstr_data[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            sec_bytes = data[sh_offset : sh_offset + sh_size] if sh_type != 8 and sh_offset < len(data) else b""
            sections.append(
                {
                    "name": name or f"sec_{idx}",
                    "va": hex(sh_addr),
                    "raw_offset": sh_offset,
                    "raw_size": sh_size,
                    "flags": hex(sh_flags),
                    "entropy": shannon_entropy(sec_bytes),
                }
            )

        # Basic ELF hardening detection via PT_GNU_STACK (0x6474e551) / PT_GNU_RELRO (0x6474e552)
        has_nx = False
        has_relro = False
        for idx in range(min(e_phnum, 64)):
            poff = e_phoff + idx * e_phentsize
            if poff + e_phentsize > len(data):
                break
            p_type = struct.unpack_from(f"{endian_char}I", data, poff)[0]
            if p_type == 0x6474E551:
                p_flags = struct.unpack_from(f"{endian_char}I", data, poff + (4 if bits == 64 else 24))[0]
                has_nx = (p_flags & 1) == 0
            elif p_type == 0x6474E552:
                has_relro = True

        return {
            "format_family": self.family,
            "format_name": f"ELF{bits}",
            "arch": arch,
            "bits": bits,
            "endianness": endianness,
            "elf_type": {1: "REL", 2: "EXEC", 3: "DYN (PIE/SO)", 4: "CORE"}.get(e_type, str(e_type)),
            "entry_point": hex(e_entry),
            "hardening": {"nx": has_nx, "relro": has_relro, "pie": e_type == 3},
            "sections": sections,
            "packer_hints": detect_packer_hints(data, [s["name"] for s in sections]),
        }


class MachOAdapter(FormatAdapter):
    family = "native"
    name = "Mach-O"
    priority = 12

    _MAGICS = {
        0xFEEDFACE: (32, "big"),
        0xCEFAEDFE: (32, "little"),
        0xFEEDFACF: (64, "big"),
        0xCFFAEDFE: (64, "little"),
        0xCAFEBABE: (32, "fat_big"),
        0xBEBAFECA: (32, "fat_little"),
    }

    def can_handle(self, path: Path, header: bytes) -> bool:
        if len(header) < 28:
            return False
        magic = struct.unpack_from(">I", header, 0)[0]
        if magic not in self._MAGICS:
            return False
        # Disambiguate Java .class (0xCAFEBABE followed by minor/major versions < 100) from Fat Mach-O
        if magic == 0xCAFEBABE:
            nfat = struct.unpack_from(">I", header, 4)[0]
            if nfat == 0 or nfat > 20 or path.suffix.lower() in (".class",):
                return False
        return True

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        magic_be = struct.unpack_from(">I", data, 0)[0]
        if magic_be == 0xCAFEBABE:
            nfat = struct.unpack_from(">I", data, 4)[0]
            slices = []
            for i in range(min(nfat, 16)):
                off = 8 + i * 20
                if off + 20 > len(data):
                    break
                cputype, _, offset, size, _ = struct.unpack_from(">IIIII", data, off)
                arch, bits = _MACHO_CPU_MAP.get(cputype, (f"cpu_0x{cputype:x}", 64))
                slices.append({"arch": arch, "bits": bits, "offset": offset, "size": size})
            return {
                "format_family": self.family,
                "format_name": "Mach-O Fat Universal",
                "arch": slices[0]["arch"] if slices else "universal",
                "bits": slices[0]["bits"] if slices else 64,
                "endianness": "mixed",
                "slices": slices,
            }

        bits, endianness = self._MAGICS[magic_be]
        e = "<" if endianness == "little" else ">"
        cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
            f"{e}IIIIII", data, 4
        )
        arch, mapped_bits = _MACHO_CPU_MAP.get(cputype, (f"cpu_0x{cputype:x}", bits))
        return {
            "format_family": self.family,
            "format_name": f"Mach-O {mapped_bits}",
            "arch": arch,
            "bits": mapped_bits,
            "endianness": endianness,
            "filetype": filetype,
            "ncmds": ncmds,
            "sizeofcmds": sizeofcmds,
            "flags": hex(flags),
            "packer_hints": detect_packer_hints(data),
        }
