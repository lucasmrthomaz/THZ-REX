use md5::Md5;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub fn compute_hashes(data: &[u8]) -> Value {
    let mut s256 = Sha256::new();
    s256.update(data);
    let mut s1 = Sha1::new();
    s1.update(data);
    let mut m5 = Md5::new();
    m5.update(data);
    json!({
        "sha256": hex::encode(s256.finalize()),
        "sha1": hex::encode(s1.finalize()),
        "md5": hex::encode(m5.finalize())
    })
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 10000.0).round() / 10000.0
}

pub fn entropy_profile(data: &[u8], block_size: usize, max_blocks: usize) -> Vec<Value> {
    if data.is_empty() {
        return Vec::new();
    }
    let step = block_size.max(data.len().div_ceil(max_blocks.max(1)));
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + step).min(data.len());
        let ent = shannon_entropy(&data[off..end]);
        let class = if ent >= 7.2 {
            "encrypted_or_compressed"
        } else if ent >= 5.0 {
            "code_or_dense_data"
        } else {
            "text_or_sparse"
        };
        out.push(json!({
            "offset": off,
            "offset_hex": format!("0x{off:x}"),
            "size": end - off,
            "entropy": ent,
            "classification": class
        }));
        off = end;
    }
    out
}

pub fn extract_strings(data: &[u8], min_len: usize, limit: usize) -> Vec<Value> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() && out.len() < limit {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let start = i;
            while i < data.len() && (data[i].is_ascii_graphic() || data[i] == b' ') {
                i += 1;
            }
            if i - start >= min_len {
                let s = String::from_utf8_lossy(&data[start..i]).to_string();
                out.push(json!({
                    "offset": start,
                    "offset_hex": format!("0x{start:x}"),
                    "encoding": "ascii",
                    "value": s
                }));
            }
        } else {
            i += 1;
        }
    }

    // UTF-16LE scan if room remains
    let mut j = 0usize;
    while j + 1 < data.len() && out.len() < limit {
        if (data[j].is_ascii_graphic() || data[j] == b' ') && data[j + 1] == 0 {
            let start = j;
            let mut chars = Vec::new();
            while j + 1 < data.len()
                && (data[j].is_ascii_graphic() || data[j] == b' ')
                && data[j + 1] == 0
            {
                chars.push(data[j]);
                j += 2;
            }
            if chars.len() >= min_len {
                let s = String::from_utf8_lossy(&chars).to_string();
                out.push(json!({
                    "offset": start,
                    "offset_hex": format!("0x{start:x}"),
                    "encoding": "utf-16le",
                    "value": s
                }));
            }
        } else {
            j += 1;
        }
    }
    out.sort_by_key(|v| v.get("offset").and_then(|o| o.as_u64()).unwrap_or(0));
    out.truncate(limit);
    out
}

pub fn detect_packer_hints(data: &[u8], section_names: &[String], global_entropy: f64) -> Vec<String> {
    let mut hints = Vec::new();
    if global_entropy >= 7.3 {
        hints.push(format!(
            "High global entropy ({global_entropy}) suggests packing, compression, or encryption."
        ));
    }
    let upper: Vec<String> = section_names.iter().map(|s| s.to_uppercase()).collect();
    if upper.iter().any(|s| s.contains("UPX")) || data.windows(4).take(8192).any(|w| w == b"UPX!") {
        hints.push("UPX packer signature detected.".to_string());
    }
    if upper.iter().any(|s| s.contains("VMPROTECT") || s.contains(".VMP")) {
        hints.push("VMProtect section signature detected.".to_string());
    }
    if upper.iter().any(|s| s.contains("THEMIDA") || s.contains("WINLICE")) {
        hints.push("Themida/WinLicense section signature detected.".to_string());
    }
    if data.windows(11).any(|w| w == b"PyInstaller") {
        hints.push("PyInstaller bundle signature detected.".to_string());
    }
    hints
}
