use serde_json::{json, Value};

use super::metrics::entropy_profile;

const CARVE_SIGS: &[(&[u8], &str)] = &[
    (b"\x7fELF", "ELF binary"),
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
];

pub fn carve_signatures(data: &[u8], limit: usize) -> Vec<Value> {
    let mut hits = Vec::new();
    for &(sig, label) in CARVE_SIGS {
        let mut pos = 0usize;
        while pos + sig.len() <= data.len() && hits.len() < limit {
            if let Some(rel) = data[pos..].windows(sig.len()).position(|w| w == sig) {
                let off = pos + rel;
                hits.push(json!({
                    "offset": off,
                    "offset_hex": format!("0x{off:x}"),
                    "signature": label,
                    "magic_hex": hex::encode(sig)
                }));
                pos = off + sig.len().max(4);
            } else {
                break;
            }
        }
    }
    hits.sort_by_key(|v| v.get("offset").and_then(|o| o.as_u64()).unwrap_or(0));
    hits.truncate(limit);
    hits
}

pub fn triage_firmware(data: &[u8]) -> Value {
    json!({
        "format_family": "firmware",
        "format_name": "Raw / Firmware Blob",
        "arch": "unknown",
        "bits": 0,
        "endianness": "unknown",
        "entropy_profile": entropy_profile(data, 4096, 128),
        "carved_signatures": carve_signatures(data, 100)
    })
}
