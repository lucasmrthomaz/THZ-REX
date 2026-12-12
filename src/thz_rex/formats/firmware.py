"""Family 3: Firmware, raw blobs, and embedded signature carving adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import FormatAdapter
from .metrics import entropy_profile

_CARVE_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "MZ/PE header candidate"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b\x08", "GZIP stream"),
    (b"\xfd7zXZ\x00", "XZ stream"),
    (b"hsqs", "SquashFS (little-endian)"),
    (b"sqsh", "SquashFS (big-endian)"),
    (b"\x27\x05\x19\x56", "U-Boot uImage"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (DTB)"),
    (b"SQLite format 3\x00", "SQLite 3 database"),
    (b"dex\n03", "Android DEX"),
    (b"\x00asm", "WebAssembly module"),
]


def carve_signatures(data: bytes, limit: int = 100) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for sig, label in _CARVE_SIGNATURES:
        start = 0
        while len(hits) < limit:
            idx = data.find(sig, start)
            if idx == -1:
                break
            # Avoid noisy false positives on 2-byte MZ unless followed by PE header hint
            if sig == b"MZ" and idx + 0x40 <= len(data):
                import struct

                pe_off = struct.unpack_from("<I", data, idx + 0x3C)[0]
                if pe_off > 4096 or idx + pe_off + 4 > len(data) or data[idx + pe_off : idx + pe_off + 4] != b"PE\x00\x00":
                    start = idx + 2
                    continue
            hits.append(
                {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "signature": label,
                    "magic_hex": sig.hex(),
                }
            )
            start = idx + max(4, len(sig))
    hits.sort(key=lambda item: item["offset"])
    return hits[:limit]


class FirmwareRawAdapter(FormatAdapter):
    family = "firmware"
    name = "Firmware / Raw Blob"
    priority = 999  # Fallback adapter when no structured format claims the file

    def can_handle(self, path: Path, header: bytes) -> bool:
        return True

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        return {
            "format_family": self.family,
            "format_name": "Raw / Firmware Blob",
            "arch": "unknown",
            "bits": 0,
            "endianness": "unknown",
            "entropy_profile": entropy_profile(data),
            "carved_signatures": carve_signatures(data),
        }
