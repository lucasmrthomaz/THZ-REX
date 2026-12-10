"""Family 2: Managed bytecode adapters (.NET, APK/DEX, JVM .class/.jar, Python .pyc, WASM)."""

from __future__ import annotations

import dis
import marshal
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from ..engines.doctor import _find_binary
from .base import FormatAdapter


class DEXAdapter(FormatAdapter):
    family = "bytecode"
    name = "Android DEX"
    priority = 20

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 112 and header[:4] == b"dex\n" and header[7:8] == b"\x00"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        version = data[4:7].decode("ascii", errors="replace")
        file_size, header_size, endian_tag = struct.unpack_from("<III", data, 32)
        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
        type_ids_size, _ = struct.unpack_from("<II", data, 64)
        method_ids_size, _ = struct.unpack_from("<II", data, 88)
        class_defs_size, _ = struct.unpack_from("<II", data, 96)
        return {
            "format_family": self.family,
            "format_name": f"Android DEX (v{version})",
            "arch": "dalvik",
            "bits": 32,
            "endianness": "little" if endian_tag == 0x12345678 else "big",
            "declared_size": file_size,
            "header_size": header_size,
            "string_ids_count": string_ids_size,
            "string_ids_offset": hex(string_ids_off),
            "type_ids_count": type_ids_size,
            "method_ids_count": method_ids_size,
            "class_defs_count": class_defs_size,
        }


class APKAdapter(FormatAdapter):
    family = "bytecode"
    name = "Android APK"
    priority = 15

    def can_handle(self, path: Path, header: bytes) -> bool:
        return path.suffix.lower() == ".apk" and header[:4] == b"PK\x03\x04"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        dex_files: list[str] = []
        native_libs: list[str] = []
        has_manifest = False
        total_entries = 0
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            total_entries = len(infos)
            for info in infos:
                if info.filename == "AndroidManifest.xml":
                    has_manifest = True
                elif info.filename.endswith(".dex"):
                    dex_files.append(info.filename)
                elif info.filename.startswith("lib/") and info.filename.endswith(".so"):
                    native_libs.append(info.filename)
        return {
            "format_family": self.family,
            "format_name": "Android APK",
            "arch": "dalvik+native",
            "bits": 32,
            "endianness": "little",
            "has_android_manifest": has_manifest,
            "dex_files": dex_files,
            "native_libraries": native_libs[:100],
            "total_zip_entries": total_entries,
        }


class JVMAdapter(FormatAdapter):
    family = "bytecode"
    name = "JVM Class/JAR"
    priority = 21

    def can_handle(self, path: Path, header: bytes) -> bool:
        if len(header) >= 8 and header[:4] == b"\xca\xfe\xba\xbe" and path.suffix.lower() == ".class":
            return True
        if path.suffix.lower() == ".jar" and header[:4] == b"PK\x03\x04":
            return True
        return False

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        if path.suffix.lower() == ".jar":
            classes: list[str] = []
            with zipfile.ZipFile(path, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".class"):
                        classes.append(name)
            return {
                "format_family": self.family,
                "format_name": "JVM JAR",
                "arch": "jvm",
                "bits": 32,
                "endianness": "big",
                "class_count": len(classes),
                "classes_sample": classes[:100],
            }
        minor, major, cp_count = struct.unpack_from(">HHH", data, 4)
        return {
            "format_family": self.family,
            "format_name": "JVM Class",
            "arch": "jvm",
            "bits": 32,
            "endianness": "big",
            "classfile_version": f"{major}.{minor}",
            "constant_pool_count": cp_count,
        }


class PycAdapter(FormatAdapter):
    family = "bytecode"
    name = "Python Bytecode (.pyc)"
    priority = 22

    def can_handle(self, path: Path, header: bytes) -> bool:
        return path.suffix.lower() == ".pyc" and len(header) >= 16

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        magic = struct.unpack_from("<H", data, 0)[0]
        flags = struct.unpack_from("<I", data, 4)[0]
        info: dict[str, Any] = {
            "format_family": self.family,
            "format_name": "Python .pyc",
            "arch": "cpython_vm",
            "bits": 32,
            "endianness": "little",
            "pyc_magic": magic,
            "bitfield_flags": hex(flags),
        }
        try:
            code_obj = marshal.loads(data[16:])
            info["co_name"] = getattr(code_obj, "co_name", None)
            info["co_filename"] = getattr(code_obj, "co_filename", None)
            info["co_names"] = list(getattr(code_obj, "co_names", ()))[:100]
            info["co_consts_count"] = len(getattr(code_obj, "co_consts", ()))
        except Exception as exc:
            info["marshal_note"] = f"Could not unmarshal with current Python version: {exc}"
        return info

    @staticmethod
    def disassemble_pyc(path: Path) -> str:
        data = path.read_bytes()
        code_obj = marshal.loads(data[16:])
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            dis.dis(code_obj)
        return buf.getvalue()


class WasmAdapter(FormatAdapter):
    family = "bytecode"
    name = "WebAssembly (.wasm)"
    priority = 23

    _SEC_NAMES = {
        0: "custom",
        1: "type",
        2: "import",
        3: "function",
        4: "table",
        5: "memory",
        6: "global",
        7: "export",
        8: "start",
        9: "element",
        10: "code",
        11: "data",
        12: "datacount",
    }

    def can_handle(self, path: Path, header: bytes) -> bool:
        return len(header) >= 8 and header[:4] == b"\x00asm"

    def triage(self, path: Path, data: bytes) -> dict[str, Any]:
        version = struct.unpack_from("<I", data, 4)[0]
        pos = 8
        sections: list[dict[str, Any]] = []
        while pos < len(data):
            sec_id = data[pos]
            pos += 1
            sec_len, shift = 0, 0
            while pos < len(data):
                b = data[pos]
                pos += 1
                sec_len |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            sections.append(
                {
                    "id": sec_id,
                    "name": self._SEC_NAMES.get(sec_id, f"unknown_{sec_id}"),
                    "offset": pos,
                    "size": sec_len,
                }
            )
            pos += sec_len
        return {
            "format_family": self.family,
            "format_name": f"WebAssembly v{version}",
            "arch": "wasm32",
            "bits": 32,
            "endianness": "little",
            "sections": sections,
        }


def decompile_bytecode(path: Path, format_name: str) -> dict[str, Any]:
    """Dispatch managed bytecode decompilation to specialist tools (ilspycmd, jadx, dis)."""
    if "pyc" in format_name.lower():
        try:
            code = PycAdapter.disassemble_pyc(path)
            return {"engine": "cpython_dis", "code": code}
        except Exception as exc:
            return {"engine": "cpython_dis", "error": str(exc)}

    if ".net" in format_name.lower() or "clr" in format_name.lower():
        ilspy = _find_binary(["ilspycmd", "ilspycmd.exe", "ilspycmd.cmd"], [Path.home() / ".dotnet" / "tools"])
        if ilspy:
            proc = subprocess.run(
                [ilspy, str(path.resolve())],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
                check=False,
            )
            return {"engine": "ilspycmd", "code": proc.stdout or proc.stderr}
        return {"engine": "none", "error": "ilspycmd not found for .NET decompilation."}

    if "apk" in format_name.lower() or "dex" in format_name.lower():
        jadx = _find_binary(["jadx", "jadx.bat", "jadx.cmd"], [Path.home() / "scoop" / "shims"])
        if jadx:
            with tempfile.TemporaryDirectory(prefix="thz_rex_jadx_") as tmp:
                out_dir = Path(tmp) / "src"
                subprocess.run(
                    [jadx, "-d", str(out_dir), "--no-res", str(path.resolve())],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                    check=False,
                )
                java_files = sorted(out_dir.rglob("*.java"))
                previews = []
                for jf in java_files[:10]:
                    rel = str(jf.relative_to(out_dir))
                    previews.append(f"// === {rel} ===\n" + jf.read_text(encoding="utf-8", errors="replace")[:2000])
                return {
                    "engine": "jadx",
                    "total_java_files": len(java_files),
                    "code": "\n\n".join(previews) if previews else "No Java files emitted by jadx.",
                }
        return {"engine": "none", "error": "jadx not found for APK/DEX decompilation."}

    return {"engine": "none", "error": f"No dedicated bytecode decompiler for {format_name}."}
