"""Tests for all 4 Format Adapter families, Layer 0 disassembly, and in-memory emulation."""

from __future__ import annotations

import py_compile
import struct
import zipfile
from pathlib import Path

from thz_rex.engines.emulation_engine import emulate_in_memory
from thz_rex.formats.registry import disassemble_layer0, triage_file


def _make_minimal_pe(path: Path) -> None:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF: x64 (0x8664), 1 section, opt_size = 240
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x0022)
    # Optional header: PE32+ (0x20b)
    opt_off = 0x84 + 20
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 16, 0x1000)
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    # Section header (.text)
    sec_off = opt_off + 240
    buf[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, 0x20, 0x1000, 0x20, 0x1C0)
    buf[0x1C0:0x1C4] = b"\x48\x31\xc0\xc3"  # xor rax, rax; ret
    path.write_bytes(bytes(buf))


def _make_minimal_elf(path: Path) -> None:
    buf = bytearray(128)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    buf[6] = 1
    struct.pack_into("<HH", buf, 16, 3, 62)  # ET_DYN, x86_64
    struct.pack_into("<QQQ", buf, 24, 0x1000, 0, 0)
    path.write_bytes(bytes(buf))


def _make_minimal_macho(path: Path) -> None:
    buf = bytearray(64)
    struct.pack_into("<IIIIIII", buf, 0, 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0)
    path.write_bytes(bytes(buf))


def _make_minimal_wasm(path: Path) -> None:
    # \0asm + v1 + type section (id=1, len=4, payload)
    path.write_bytes(b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00")


def _make_minimal_dex(path: Path) -> None:
    buf = bytearray(112)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", buf, 32, 112, 112, 0x12345678)
    struct.pack_into("<II", buf, 56, 3, 112)
    path.write_bytes(bytes(buf))


def test_native_pe_elf_macho(tmp_path: Path) -> None:
    pe_path = tmp_path / "sample.exe"
    _make_minimal_pe(pe_path)
    pe = triage_file(pe_path)
    assert pe["format_family"] == "native"
    assert pe["format_name"] == "PE32+"
    assert pe["arch"] == "x64"
    assert pe["sections"][0]["name"] == ".text"

    # Layer 0 disassembly & in-memory emulation
    dis = disassemble_layer0(pe_path, arch="x64", offset=0x1C0, count=2)
    assert dis["engine"] in ("capstone", "radare2")
    assert dis["instructions"][0]["mnemonic"] == "xor"

    emu = emulate_in_memory(pe_path, arch="x64", offset=0x1C0, size=64, steps=1)
    assert emu["engine"] in ("unicorn", "r2_esil")

    elf_path = tmp_path / "sample.elf"
    _make_minimal_elf(elf_path)
    elf = triage_file(elf_path)
    assert elf["format_name"] == "ELF64"
    assert elf["arch"] == "x64"
    assert elf["hardening"]["pie"] is True

    macho_path = tmp_path / "sample.macho"
    _make_minimal_macho(macho_path)
    macho = triage_file(macho_path)
    assert macho["format_name"] == "Mach-O 64"
    assert macho["arch"] == "x64"


def test_bytecode_wasm_dex_pyc(tmp_path: Path) -> None:
    wasm_path = tmp_path / "mod.wasm"
    _make_minimal_wasm(wasm_path)
    wasm = triage_file(wasm_path)
    assert wasm["format_family"] == "bytecode"
    assert "WebAssembly" in wasm["format_name"]
    assert wasm["sections"][0]["name"] == "type"

    dex_path = tmp_path / "classes.dex"
    _make_minimal_dex(dex_path)
    dex = triage_file(dex_path)
    assert dex["format_family"] == "bytecode"
    assert "DEX" in dex["format_name"]
    assert dex["string_ids_count"] == 3

    py_src = tmp_path / "hello.py"
    py_src.write_text("def greet():\n    return 'thz-rex'\n", encoding="utf-8")
    pyc_path = tmp_path / "hello.pyc"
    py_compile.compile(str(py_src), cfile=str(pyc_path))
    pyc = triage_file(pyc_path)
    assert pyc["format_family"] == "bytecode"
    assert "pyc" in pyc["format_name"].lower()


def test_firmware_carving_and_archives(tmp_path: Path) -> None:
    blob_path = tmp_path / "firmware.bin"
    blob_path.write_bytes(b"\xff" * 256 + b"\x7fELF" + b"\x00" * 64 + b"hsqs" + b"\x00" * 64)
    fw = triage_file(blob_path)
    assert fw["format_family"] == "firmware"
    sigs = {hit["signature"] for hit in fw["carved_signatures"]}
    assert "ELF binary" in sigs
    assert "SquashFS (little-endian)" in sigs

    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("payload.txt", "hello thz-rex")
    z = triage_file(zip_path)
    assert z["format_family"] == "archive"
    assert z["format_name"] == "ZIP"
    assert z["entries"][0]["name"] == "payload.txt"
