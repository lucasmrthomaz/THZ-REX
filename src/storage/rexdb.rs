use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn get_thz_rex_home() -> PathBuf {
    if let Ok(env_home) = std::env::var("THZ_REX_HOME") {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".thz-rex")
}

pub fn compute_sha256(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn utc_now() -> String {
    Utc::now().to_rfc3339()
}

pub struct RexDatabase {
    pub db_path: PathBuf,
    pub sha256: String,
}

impl RexDatabase {
    pub fn db_dir() -> PathBuf {
        get_thz_rex_home().join("db")
    }

    pub fn open_for_sample(sample_path: &Path) -> Result<Self, String> {
        let abs = fs::canonicalize(sample_path)
            .map_err(|e| format!("Sample file not found ({}): {e}", sample_path.display()))?;
        if !abs.is_file() {
            return Err(format!("Not a regular file: {}", abs.display()));
        }
        let sha256 = compute_sha256(&abs)?;
        let size = fs::metadata(&abs).map(|m| m.len() as i64).unwrap_or(0);
        let db = Self::new(Self::db_dir().join(format!("{sha256}.rexdb")), sha256)?;
        db.register_sample(&abs, size)?;
        Ok(db)
    }

    pub fn open_by_sha256(sha256: &str) -> Result<Self, String> {
        let clean = sha256.trim().to_lowercase();
        let db_path = Self::db_dir().join(format!("{clean}.rexdb"));
        if !db_path.is_file() {
            return Err(format!("No .rexdb database found for SHA-256: {clean}"));
        }
        Self::new(db_path, clean)
    }

    pub fn new(db_path: PathBuf, sha256: String) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed to create db dir: {e}"))?;
        }
        let db = Self { db_path, sha256 };
        db.init_schema()?;
        Ok(db)
    }

    fn connect(&self) -> Result<Connection, String> {
        Connection::open(&self.db_path).map_err(|e| format!("SQLite open error: {e}"))
    }

    fn init_schema(&self) -> Result<(), String> {
        let conn = self.connect()?;
        conn.execute_batch(
            "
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
            ",
        )
        .map_err(|e| format!("Schema init error: {e}"))
    }

    pub fn register_sample(&self, path: &Path, size: i64) -> Result<(), String> {
        let conn = self.connect()?;
        let now = utc_now();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sample")
            .to_string();
        let path_str = path.to_string_lossy().to_string();
        let exists: Option<String> = conn
            .query_row(
                "SELECT sha256 FROM sample_meta WHERE sha256 = ?1",
                params![self.sha256],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_some() {
            conn.execute(
                "UPDATE sample_meta SET path = ?1, filename = ?2, size = ?3, updated_at = ?4 WHERE sha256 = ?5",
                params![path_str, filename, size, now, self.sha256],
            )
            .map_err(|e| e.to_string())?;
        } else {
            conn.execute(
                "INSERT INTO sample_meta (sha256, path, filename, size, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![self.sha256, path_str, filename, size, now, now],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn save_triage(&self, triage: &Value) -> Result<(), String> {
        let conn = self.connect()?;
        let now = utc_now();
        let triage_json = serde_json::to_string(triage).map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE sample_meta SET format_family = ?1, format_name = ?2, arch = ?3, bits = ?4, endianness = ?5, updated_at = ?6, triage_json = ?7 WHERE sha256 = ?8",
            params![
                triage.get("format_family").and_then(|v| v.as_str()),
                triage.get("format_name").and_then(|v| v.as_str()),
                triage.get("arch").and_then(|v| v.as_str()),
                triage.get("bits").and_then(|v| v.as_i64()),
                triage.get("endianness").and_then(|v| v.as_str()),
                now,
                triage_json,
                self.sha256
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_meta(&self) -> Result<Value, String> {
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT sha256, path, filename, size, format_family, format_name, arch, bits, endianness, created_at, updated_at, triage_json FROM sample_meta WHERE sha256 = ?1",
                params![self.sha256],
                |r| {
                    let triage_str: Option<String> = r.get(11)?;
                    let triage_val = triage_str
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                        .unwrap_or(Value::Null);
                    Ok(json!({
                        "sha256": r.get::<_, String>(0)?,
                        "path": r.get::<_, String>(1)?,
                        "filename": r.get::<_, String>(2)?,
                        "size": r.get::<_, i64>(3)?,
                        "format_family": r.get::<_, Option<String>>(4)?,
                        "format_name": r.get::<_, Option<String>>(5)?,
                        "arch": r.get::<_, Option<String>>(6)?,
                        "bits": r.get::<_, Option<i64>>(7)?,
                        "endianness": r.get::<_, Option<String>>(8)?,
                        "created_at": r.get::<_, String>(9)?,
                        "updated_at": r.get::<_, String>(10)?,
                        "triage": triage_val
                    }))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(row.unwrap_or_else(|| json!({})))
    }

    pub fn rename_symbol(
        &self,
        address: &str,
        name: &str,
        kind: &str,
        signature: Option<&str>,
    ) -> Result<Value, String> {
        let conn = self.connect()?;
        let now = utc_now();
        let addr = address.trim();
        let clean_name = name.trim();
        conn.execute(
            "INSERT INTO symbols (address, name, kind, signature, source, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'analyst', ?5)
             ON CONFLICT(address) DO UPDATE SET
               name = excluded.name,
               kind = excluded.kind,
               signature = COALESCE(excluded.signature, symbols.signature),
               source = excluded.source,
               updated_at = excluded.updated_at",
            params![addr, clean_name, kind, signature, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "address": addr,
            "name": clean_name,
            "kind": kind,
            "signature": signature,
            "source": "analyst",
            "updated_at": now
        }))
    }

    pub fn define_type(&self, name: &str, definition: &str, kind: &str) -> Result<Value, String> {
        let conn = self.connect()?;
        let now = utc_now();
        let clean_name = name.trim();
        conn.execute(
            "INSERT INTO types (name, kind, definition, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
               kind = excluded.kind,
               definition = excluded.definition,
               updated_at = excluded.updated_at",
            params![clean_name, kind, definition, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "name": clean_name,
            "kind": kind,
            "definition": definition,
            "updated_at": now
        }))
    }

    pub fn add_comment(&self, address: &str, body: &str) -> Result<Value, String> {
        let conn = self.connect()?;
        let now = utc_now();
        let addr = address.trim();
        conn.execute(
            "INSERT INTO comments (address, body, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(address) DO UPDATE SET
               body = excluded.body,
               updated_at = excluded.updated_at",
            params![addr, body, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({"address": addr, "body": body, "updated_at": now}))
    }

    pub fn add_evidence(
        &self,
        claim: &str,
        engine: &str,
        address: Option<&str>,
        file_offset: Option<i64>,
        byte_excerpt: Option<&str>,
        confidence: &str,
    ) -> Result<Value, String> {
        let conn = self.connect()?;
        let now = utc_now();
        conn.execute(
            "INSERT INTO evidences (claim, address, file_offset, byte_excerpt, engine, confidence, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![claim, address, file_offset, byte_excerpt, engine, confidence, now],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        Ok(json!({
            "id": id,
            "claim": claim,
            "address": address,
            "file_offset": file_offset,
            "byte_excerpt": byte_excerpt,
            "engine": engine,
            "confidence": confidence,
            "created_at": now
        }))
    }

    pub fn list_annotations(&self) -> Result<Value, String> {
        let conn = self.connect()?;
        let mut symbols = Vec::new();
        let mut stmt = conn
            .prepare("SELECT address, name, kind, signature, source, updated_at FROM symbols ORDER BY address")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "address": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "kind": r.get::<_, String>(2)?,
                    "signature": r.get::<_, Option<String>>(3)?,
                    "source": r.get::<_, String>(4)?,
                    "updated_at": r.get::<_, String>(5)?
                }))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            symbols.push(row.map_err(|e| e.to_string())?);
        }

        let mut types = Vec::new();
        let mut stmt = conn
            .prepare("SELECT name, kind, definition, updated_at FROM types ORDER BY name")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "name": r.get::<_, String>(0)?,
                    "kind": r.get::<_, String>(1)?,
                    "definition": r.get::<_, String>(2)?,
                    "updated_at": r.get::<_, String>(3)?
                }))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            types.push(row.map_err(|e| e.to_string())?);
        }

        let mut comments = Vec::new();
        let mut stmt = conn
            .prepare("SELECT address, body, updated_at FROM comments ORDER BY address")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "address": r.get::<_, String>(0)?,
                    "body": r.get::<_, String>(1)?,
                    "updated_at": r.get::<_, String>(2)?
                }))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            comments.push(row.map_err(|e| e.to_string())?);
        }

        let mut evidences = Vec::new();
        let mut stmt = conn
            .prepare("SELECT id, claim, address, file_offset, byte_excerpt, engine, confidence, created_at FROM evidences ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "claim": r.get::<_, String>(1)?,
                    "address": r.get::<_, Option<String>>(2)?,
                    "file_offset": r.get::<_, Option<i64>>(3)?,
                    "byte_excerpt": r.get::<_, Option<String>>(4)?,
                    "engine": r.get::<_, String>(5)?,
                    "confidence": r.get::<_, String>(6)?,
                    "created_at": r.get::<_, String>(7)?
                }))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            evidences.push(row.map_err(|e| e.to_string())?);
        }

        Ok(json!({
            "symbols": symbols,
            "types": types,
            "comments": comments,
            "evidences": evidences
        }))
    }

    pub fn put_cache(&self, payload: &str, key: Option<&str>) -> Result<String, String> {
        let conn = self.connect()?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cache_key = key
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{:010x}", nanos & 0xffff_ffff_ff));
        let now = utc_now();
        conn.execute(
            "INSERT INTO cache (cache_key, payload, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(cache_key) DO UPDATE SET payload = excluded.payload, created_at = excluded.created_at",
            params![cache_key, payload, now],
        )
        .map_err(|e| e.to_string())?;
        Ok(cache_key)
    }

    pub fn get_cache(&self, cache_key: &str) -> Result<Option<String>, String> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT payload FROM cache WHERE cache_key = ?1",
            params![cache_key],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn find_cache_globally(cache_key: &str) -> Option<(String, String)> {
        let dir = Self::db_dir();
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rexdb") {
                continue;
            }
            if let Ok(conn) = Connection::open(&path) {
                if let Ok(Some(payload)) = conn
                    .query_row(
                        "SELECT payload FROM cache WHERE cache_key = ?1",
                        params![cache_key],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                {
                    let sha = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    return Some((sha, payload));
                }
            }
        }
        None
    }

    pub fn list_samples() -> Vec<Value> {
        let dir = Self::db_dir();
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rexdb") {
                continue;
            }
            if let Ok(conn) = Connection::open(&path) {
                if let Ok(Some(item)) = conn
                    .query_row(
                        "SELECT sha256, path, filename, size, format_family, format_name, arch, bits, updated_at FROM sample_meta LIMIT 1",
                        [],
                        |r| {
                            Ok(json!({
                                "sha256": r.get::<_, String>(0)?,
                                "path": r.get::<_, String>(1)?,
                                "filename": r.get::<_, String>(2)?,
                                "size": r.get::<_, i64>(3)?,
                                "format_family": r.get::<_, Option<String>>(4)?,
                                "format_name": r.get::<_, Option<String>>(5)?,
                                "arch": r.get::<_, Option<String>>(6)?,
                                "bits": r.get::<_, Option<i64>>(7)?,
                                "updated_at": r.get::<_, String>(8)?
                            }))
                        },
                    )
                    .optional()
                {
                    items.push(item);
                }
            }
        }
        items
    }

    pub fn is_tracked_path(candidate: &str) -> bool {
        let dir = Self::db_dir();
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        let target = fs::canonicalize(candidate)
            .unwrap_or_else(|_| PathBuf::from(candidate))
            .to_string_lossy()
            .to_lowercase();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rexdb") {
                continue;
            }
            if let Ok(conn) = Connection::open(&path) {
                if let Ok(Some(stored)) = conn
                    .query_row("SELECT path FROM sample_meta LIMIT 1", [], |r| r.get::<_, String>(0))
                    .optional()
                {
                    if stored.to_lowercase() == target {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn export_snapshot(&self) -> Result<Value, String> {
        let sample = self.get_meta()?;
        let ann = self.list_annotations()?;
        Ok(json!({
            "sample": sample,
            "symbols": ann["symbols"],
            "types": ann["types"],
            "comments": ann["comments"],
            "evidences": ann["evidences"]
        }))
    }
}
