"""Family 4: Compound archives, installers, and static libraries (ZIP, AR, MSI/OLE2, NSIS, COFF obj)."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any

from .base import FormatAdapter


class ZipArchiveAdapter(FormatAdapter):
    family = "archive"
    name = "ZIP Archive"
    priority = 30

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 4 and header[:4] in (b"PK\x03\x04", b"PK\x05\x06")

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        total_uncompressed = 0
        suspicious_paths: list[str] = []
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist()[:300]:
                total_uncompressed += info.file_size
                if ".." in info.filename or info.filename.startswith(("/", "\\")):
                    suspicious_paths.append(info.filename)
                entries.append(
                    {
                        "name": info.filename,
                        "compressed_size": info.compress_size,
                        "uncompressed_size": info.file_size,
                    }
                )
        return {
            "format_family": self.family,
            "format_name": "ZIP",
            "arch": "container",
            "bits": 0,
            "endianness": "little",
            "entries_sampled": len(entries),
            "total_uncompressed_bytes": total_uncompressed,
            "zip_slip_warnings": suspicious_paths,
            "entries": entries[:100],
        }


class ArLibraryAdapter(FormatAdapter):
    family = "archive"
    name = "AR / Static Library (.a/.lib)"
    priority = 31

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 8 and header[:8] == b"!<arch>\n"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        pos = 8
        members: list[dict[str, Any]] = []
        while pos + 60 <= len(data) and len(members) < 200:
            hdr = data[pos : pos + 60]
            if hdr[58:60] != b"`\n":
                break
            name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
            size_str = hdr[48:58].decode("ascii", errors="replace").strip()
            try:
                size = int(size_str)
            except ValueError:
                break
            members.append({"name": name, "offset": pos + 60, "size": size})
            pos += 60 + size + (size % 2)
        return {
            "format_family": self.family,
            "format_name": "AR Static Library",
            "arch": "container",
            "bits": 0,
            "endianness": "little",
            "members_count": len(members),
            "members": members[:100],
        }


class OLE2MsiAdapter(FormatAdapter):
    family = "archive"
    name = "OLE2 / MSI Compound File"
    priority = 32

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 8 and header[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        sector_shift = struct.unpack_from("<H", data, 30)[0] if len(data) >= 32 else 9
        return {
            "format_family": self.family,
            "format_name": "MSI / OLE2 Compound Document",
            "arch": "container",
            "bits": 0,
            "endianness": "little",
            "sector_size": 1 << sector_shift if sector_shift < 16 else 512,
            "hint": "Use `7z l` or `msiexec /a` (extraction-only) if deep MSI table inspection is needed.",
        }


class NSISAdapter(FormatAdapter):
    family = "archive"
    name = "NSIS Installer"
    priority = 9  # Check before generic PE if NSIS signature is present

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 64 and header[:2] == b"MZ" and b"NullsoftInst" in header[:8192]

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        idx = data.find(b"NullsoftInst")
        return {
            "format_family": self.family,
            "format_name": "NSIS Installer (PE + Nullsoft payload)",
            "arch": "x86",
            "bits": 32,
            "endianness": "little",
            "nsis_signature_offset": hex(idx) if idx >= 0 else None,
        }


class COFFObjectAdapter(FormatAdapter):
    family = "archive"
    name = "COFF Object (.obj)"
    priority = 33

    def can_handle(self, path: Path, header: bytes) -> bool:
        if path.suffix.lower() != ".obj" or len(header) < 20:
            return False
        machine = struct.unpack_from("<H", header, 0)[0]
        return machine in (0x014C, 0x8664, 0xAA64)

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        machine, num_sections, timestamp, sym_off, num_syms = struct.unpack_from("<HHIII", data, 0)
        return {
            "format_family": self.family,
            "format_name": "COFF Object",
            "arch": {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(machine, hex(machine)),
            "bits": 64 if machine in (0x8664, 0xAA64) else 32,
            "endianness": "little",
            "sections_count": num_sections,
            "symbols_count": num_syms,
            "symbol_table_offset": hex(sym_off),
            "timestamp": timestamp,
        }
