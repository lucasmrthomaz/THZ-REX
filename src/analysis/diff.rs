use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};

use crate::engines::r2_engine::R2Engine;
use crate::formats::triage_file;

fn extract_section_names(triage: &Value) -> BTreeSet<String> {
    triage
        .get("sections")
        .and_then(|s| s.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_string_set(triage: &Value) -> BTreeSet<String> {
    triage
        .get("strings_sample")
        .and_then(|s| s.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("value").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn diff_binaries(path_a: &Path, path_b: &Path) -> Result<Value, String> {
    let triage_a = triage_file(path_a, 300)?;
    let triage_b = triage_file(path_b, 300)?;

    let secs_a = extract_section_names(&triage_a);
    let secs_b = extract_section_names(&triage_b);
    let str_a = extract_string_set(&triage_a);
    let str_b = extract_string_set(&triage_b);

    let common = str_a.intersection(&str_b).count();
    let union = str_a.union(&str_b).count();
    let similarity = if union == 0 {
        1.0
    } else {
        ((common as f64 / union as f64) * 10000.0).round() / 10000.0
    };

    let size_a = triage_a.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
    let size_b = triage_b.get("size").and_then(|v| v.as_i64()).unwrap_or(0);

    let mut res = json!({
        "sample_a": {
            "filename": triage_a["filename"],
            "sha256": triage_a["hashes"]["sha256"],
            "size": size_a,
            "format": triage_a["format_name"],
            "entropy": triage_a["global_entropy"]
        },
        "sample_b": {
            "filename": triage_b["filename"],
            "sha256": triage_b["hashes"]["sha256"],
            "size": size_b,
            "format": triage_b["format_name"],
            "entropy": triage_b["global_entropy"]
        },
        "size_delta": size_b - size_a,
        "sections_added": secs_b.difference(&secs_a).cloned().collect::<Vec<_>>(),
        "sections_removed": secs_a.difference(&secs_b).cloned().collect::<Vec<_>>(),
        "strings_only_in_a": str_a.difference(&str_b).take(50).cloned().collect::<Vec<_>>(),
        "strings_only_in_b": str_b.difference(&str_a).take(50).cloned().collect::<Vec<_>>(),
        "string_jaccard_similarity": similarity
    });

    let r2 = R2Engine::new();
    if r2.available()
        && triage_a.get("format_family").and_then(|v| v.as_str()) == Some("native")
        && triage_b.get("format_family").and_then(|v| v.as_str()) == Some("native")
    {
        if let (Ok(fa), Ok(fb)) = (r2.analyze_functions(path_a), r2.analyze_functions(path_b)) {
            let set_a: BTreeSet<String> = fa
                .iter()
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect();
            let set_b: BTreeSet<String> = fb
                .iter()
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect();
            if let Some(obj) = res.as_object_mut() {
                obj.insert(
                    "functions_added".to_string(),
                    json!(set_b.difference(&set_a).take(50).cloned().collect::<Vec<_>>()),
                );
                obj.insert(
                    "functions_removed".to_string(),
                    json!(set_a.difference(&set_b).take(50).cloned().collect::<Vec<_>>()),
                );
            }
        }
    }

    Ok(res)
}
