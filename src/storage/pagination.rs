use serde_json::{json, Value};

use super::rexdb::RexDatabase;

pub fn paginate_items(items: Vec<Value>, offset: usize, limit: usize) -> Value {
    let safe_limit = limit.clamp(1, 500);
    let total = items.len();
    let safe_offset = offset.min(total);
    let end = (safe_offset + safe_limit).min(total);
    let sliced = items[safe_offset..end].to_vec();
    let returned = sliced.len();
    let has_more = end < total;
    let next_offset = if has_more { Some(end) } else { None };
    json!({
        "items": sliced,
        "total": total,
        "offset": safe_offset,
        "limit": safe_limit,
        "returned": returned,
        "has_more": has_more,
        "next_offset": next_offset
    })
}

pub fn truncate_text(text: &str, max_chars: usize, db: Option<&RexDatabase>) -> Value {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return json!({
            "text": text,
            "truncated": false,
            "total_chars": total_chars,
            "raw_id": Value::Null
        });
    }
    let raw_id = db.and_then(|d| d.put_cache(text, None).ok());
    let preview: String = text.chars().take(max_chars).collect();
    json!({
        "text": preview,
        "truncated": true,
        "total_chars": total_chars,
        "raw_id": raw_id
    })
}
