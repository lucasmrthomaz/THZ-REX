"""Binary metrics: hashes, Shannon entropy, ASCII/UTF-16LE strings, packer heuristics."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def entropy_profile(data: bytes, block_size: int = 4096, max_blocks: int = 128) -> list[dict[str, Any]]:
    if not data:
        return []
    step = max(block_size, (len(data) + max_blocks - 1) // max_blocks)
    profile: list[dict[str, Any]] = []
    for off in range(0, len(data), step):
        chunk = data[off : off + step]
        ent = shannon_entropy(chunk)
        classification = "encrypted_or_compressed" if ent >= 7.2 else ("code_or_dense_data" if ent >= 5.0 else "text_or_sparse")
        profile.append(
            {
                "offset": off,
                "offset_hex": hex(off),
                "size": len(chunk),
                "entropy": ent,
                "classification": classification,
            }
        )
    return profile


def extract_strings(
    data: bytes,
    min_len: int = 4,
    limit: int = 200,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for match in _ASCII_RE.finditer(data):
        if len(match.group()) < min_len:
            continue
        results.append(
            {
                "offset": match.start(),
                "offset_hex": hex(match.start()),
                "encoding": "ascii",
                "value": match.group().decode("ascii", errors="replace"),
            }
        )
        if len(results) >= limit:
            return results

    for match in _UTF16LE_RE.finditer(data):
        raw = match.group()
        if len(raw) // 2 < min_len:
            continue
        results.append(
            {
                "offset": match.start(),
                "offset_hex": hex(match.start()),
                "encoding": "utf-16le",
                "value": raw.decode("utf-16le", errors="replace"),
            }
        )
        if len(results) >= limit:
            break
    results.sort(key=lambda item: item["offset"])
    return results[:limit]


def detect_packer_hints(data: bytes, section_names: list[str] | None = None, global_entropy: float | None = None) -> list[str]:
    hints: list[str] = []
    ent = global_entropy if global_entropy is not None else shannon_entropy(data)
    if ent >= 7.3:
        hints.append(f"High global entropy ({ent}) suggests packing, compression, or encryption.")
    names_upper = {n.upper().strip("\x00") for n in (section_names or [])}
    if any("UPX" in n for n in names_upper) or b"UPX!" in data[:8192]:
        hints.append("UPX packer signature detected.")
    if any(n in names_upper for n in (".VMPROTECT", ".VMP0", ".VMP1")):
        hints.append("VMProtect section signature detected.")
    if any(n in names_upper for n in (".THEMIDA", ".WINLICE")):
        hints.append("Themida/WinLicense section signature detected.")
    if b"PyInstaller" in data or b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        hints.append("PyInstaller bundle signature detected.")
    return hints


def read_sample_bytes(path: Path, max_bytes: int | None = None) -> bytes:
    with path.open("rb") as fh:
        return fh.read(max_bytes) if max_bytes else fh.read()
