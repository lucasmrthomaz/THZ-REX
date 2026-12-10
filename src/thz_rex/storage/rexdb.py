"""Persistent SQLite knowledge base (.rexdb) keyed by sample SHA-256."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_thz_rex_home() -> Path:
    """Return portable THZ-REX home directory ($THZ_REX_HOME or ~/.thz-rex)."""
    env_home = os.environ.get("THZ_REX_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path.home() / ".thz-rex"


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


class RexDatabase:
    """SQLite-backed knowledge base for a single binary sample."""

    def __init__(self, db_path: Path, sha256: str) -> None:
        self.db_path = db_path
        self.sha256 = sha256
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @classmethod
    def db_dir(cls) -> Path:
        return get_thz_rex_home() / "db"

    @classmethod
    def open_for_sample(cls, file_path: str | Path) -> "RexDatabase":
        """Open or initialize the .rexdb database for a given sample path."""
        path = Path(file_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Sample file not found: {path}")
        sha256 = compute_sha256(path)
        db = cls(cls.db_dir() / f"{sha256}.rexdb", sha256)
        db.register_sample(path, path.stat().st_size)
        return db

    @classmethod
    def open_by_sha256(cls, sha256: str) -> "RexDatabase":
        """Open an existing .rexdb database by SHA-256."""
        clean = sha256.strip().lower()
        db_path = cls.db_dir() / f"{clean}.rexdb"
        if not db_path.is_file():
            raise FileNotFoundError(f"No .rexdb database found for SHA-256: {clean}")
        return cls(db_path, clean)

    @classmethod
    def list_samples(cls) -> list[dict[str, Any]]:
        """List all tracked samples across .rexdb files."""
        db_dir = cls.db_dir()
        if not db_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for db_file in sorted(db_dir.glob("*.rexdb")):
            try:
                with sqlite3.connect(db_file) as conn:
                    conn.row_factory = sqlite3.Row
                    row = conn.execute(
                        "SELECT sha256, path, filename, size, format_family, format_name, arch, bits, updated_at FROM sample_meta LIMIT 1"
                    ).fetchone()
                    if row:
                        items.append(dict(row))
            except sqlite3.Error:
                continue
        return items

    @classmethod
    def is_tracked_path(cls, candidate_path: str | Path) -> bool:
        """Check whether a filesystem path is registered in any .rexdb."""
        db_dir = cls.db_dir()
        if not db_dir.is_dir():
            return False
        try:
            target = str(Path(candidate_path).expanduser().resolve()).lower()
        except OSError:
            return False
        for db_file in db_dir.glob("*.rexdb"):
            try:
                with sqlite3.connect(db_file) as conn:
                    row = conn.execute("SELECT path FROM sample_meta LIMIT 1").fetchone()
                    if row and row[0] and str(row[0]).lower() == target:
                        return True
            except sqlite3.Error:
                continue
        return False

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sample_meta (
                    sha256 TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    format_family TEXT,
                    format_name TEXT,
                    arch TEXT,
                    bits INTEGER,
                    endianness TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    triage_json TEXT
                );
                CREATE TABLE IF NOT EXISTS symbols (
                    address TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'function',
                    signature TEXT,
                    source TEXT NOT NULL DEFAULT 'analyst',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS types (
                    name TEXT PRIMARY KEY,
                    kind TEXT NOT NULL DEFAULT 'struct',
                    definition TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS comments (
                    address TEXT PRIMARY KEY,
                    body TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidences (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    claim TEXT NOT NULL,
                    address TEXT,
                    file_offset INTEGER,
                    byte_excerpt TEXT,
                    engine TEXT NOT NULL,
                    confidence TEXT NOT NULL DEFAULT 'high',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cache (
                    cache_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def register_sample(self, path: Path, size: int) -> None:
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT sha256 FROM sample_meta WHERE sha256 = ?", (self.sha256,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE sample_meta SET path = ?, filename = ?, size = ?, updated_at = ? WHERE sha256 = ?",
                    (str(path), path.name, size, now, self.sha256),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO sample_meta (sha256, path, filename, size, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (self.sha256, str(path), path.name, size, now, now),
                )

    def save_triage(self, triage: dict[str, Any]) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE sample_meta
                SET format_family = ?, format_name = ?, arch = ?, bits = ?, endianness = ?,
                    updated_at = ?, triage_json = ?
                WHERE sha256 = ?
                """,
                (
                    triage.get("format_family"),
                    triage.get("format_name"),
                    triage.get("arch"),
                    triage.get("bits"),
                    triage.get("endianness"),
                    now,
                    json.dumps(triage, ensure_ascii=False),
                    self.sha256,
                ),
            )

    def get_meta(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sample_meta WHERE sha256 = ?", (self.sha256,)
            ).fetchone()
            if not row:
                return {}
            data = dict(row)
            if data.get("triage_json"):
                try:
                    data["triage"] = json.loads(data["triage_json"])
                except json.JSONDecodeError:
                    data["triage"] = None
            data.pop("triage_json", None)
            return data

    def rename_symbol(
        self,
        address: str,
        name: str,
        kind: str = "function",
        signature: str | None = None,
        source: str = "analyst",
    ) -> dict[str, Any]:
        now = _utc_now()
        addr = address.strip()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO symbols (address, name, kind, signature, source, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    name = excluded.name,
                    kind = excluded.kind,
                    signature = COALESCE(excluded.signature, symbols.signature),
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (addr, name.strip(), kind, signature, source, now),
            )
        return {
            "address": addr,
            "name": name.strip(),
            "kind": kind,
            "signature": signature,
            "source": source,
            "updated_at": now,
        }

    def define_type(self, name: str, definition: str, kind: str = "struct") -> dict[str, Any]:
        now = _utc_now()
        clean_name = name.strip()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO types (name, kind, definition, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    kind = excluded.kind,
                    definition = excluded.definition,
                    updated_at = excluded.updated_at
                """,
                (clean_name, kind, definition, now),
            )
        return {"name": clean_name, "kind": kind, "definition": definition, "updated_at": now}

    def add_comment(self, address: str, body: str) -> dict[str, Any]:
        now = _utc_now()
        addr = address.strip()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO comments (address, body, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    body = excluded.body,
                    updated_at = excluded.updated_at
                """,
                (addr, body, now),
            )
        return {"address": addr, "body": body, "updated_at": now}

    def add_evidence(
        self,
        claim: str,
        engine: str,
        address: str | None = None,
        file_offset: int | None = None,
        byte_excerpt: str | None = None,
        confidence: str = "high",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO evidences (claim, address, file_offset, byte_excerpt, engine, confidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (claim, address, file_offset, byte_excerpt, engine, confidence, now),
            )
            evidence_id = cur.lastrowid
        return {
            "id": evidence_id,
            "claim": claim,
            "address": address,
            "file_offset": file_offset,
            "byte_excerpt": byte_excerpt,
            "engine": engine,
            "confidence": confidence,
            "created_at": now,
        }

    def list_annotations(self) -> dict[str, Any]:
        with self._connect() as conn:
            symbols = [
                dict(r)
                for r in conn.execute("SELECT * FROM symbols ORDER BY address").fetchall()
            ]
            types = [
                dict(r) for r in conn.execute("SELECT * FROM types ORDER BY name").fetchall()
            ]
            comments = [
                dict(r)
                for r in conn.execute("SELECT * FROM comments ORDER BY address").fetchall()
            ]
            evidences = [
                dict(r)
                for r in conn.execute("SELECT * FROM evidences ORDER BY id").fetchall()
            ]
        return {
            "symbols": symbols,
            "types": types,
            "comments": comments,
            "evidences": evidences,
        }

    def put_cache(self, payload: str, key: str | None = None) -> str:
        cache_key = key or uuid.uuid4().hex[:10]
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cache (cache_key, payload, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload = excluded.payload,
                    created_at = excluded.created_at
                """,
                (cache_key, payload, now),
            )
        return cache_key

    def get_cache(self, cache_key: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload FROM cache WHERE cache_key = ?", (cache_key,)
            ).fetchone()
            return row[0] if row else None

    @classmethod
    def find_cache_globally(cls, cache_key: str) -> tuple[str, str] | None:
        """Search all .rexdb files for a cached raw payload."""
        db_dir = cls.db_dir()
        if not db_dir.is_dir():
            return None
        for db_file in db_dir.glob("*.rexdb"):
            try:
                with sqlite3.connect(db_file) as conn:
                    row = conn.execute(
                        "SELECT payload FROM cache WHERE cache_key = ?", (cache_key,)
                    ).fetchone()
                    if row:
                        return db_file.stem, row[0]
            except sqlite3.Error:
                continue
        return None

    def export_snapshot(self) -> dict[str, Any]:
        """Return full serializable snapshot of metadata, annotations, and evidences."""
        return {
            "sample": self.get_meta(),
            **self.list_annotations(),
        }
