"""Tests for .rexdb persistence, Evidence Ledger, cache/raw, and exporters."""

from __future__ import annotations

import json
from pathlib import Path

from thz_rex.analysis.exporter import export_report
from thz_rex.formats.registry import triage_file
from thz_rex.storage.pagination import truncate_text
from thz_rex.storage.rexdb import RexDatabase


def test_rexdb_lifecycle_and_exports(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("THZ_REX_HOME", str(tmp_path / "rex_home"))
    sample = tmp_path / "firmware.bin"
    sample.write_bytes(b"\x00" * 128 + b"SECRET_KEY_1234" + b"\x00" * 128)

    triage = triage_file(sample)
    db = RexDatabase.open_for_sample(sample)
    db.save_triage(triage)
    db.rename_symbol("0x401000", "decrypt_config", signature="int decrypt_config(uint8_t *buf)")
    db.define_type("rex_cfg_t", "typedef struct { uint32_t magic; uint32_t len; } rex_cfg_t;")
    db.add_comment("0x401000", "XOR loop with 0x5A key")
    db.add_evidence(
        claim="Found embedded key string",
        engine="layer0",
        file_offset=128,
        byte_excerpt="534543524554",
        confidence="high",
    )

    # Cache / raw retrieval
    trunc = truncate_text("A" * 200, max_chars=50, db=db)
    assert trunc["truncated"] is True
    assert trunc["raw_id"] is not None
    found = RexDatabase.find_cache_globally(trunc["raw_id"])
    assert found is not None and len(found[1]) == 200

    # Exports
    md = export_report(db, fmt="markdown")
    assert "decrypt_config" in md
    assert "Evidence Ledger" in md

    hdr = export_report(db, fmt="c_header")
    assert "rex_cfg_t" in hdr
    assert "decrypt_config" in hdr

    sarif = json.loads(export_report(db, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
