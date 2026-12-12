"""Pagination and EcoLLM-friendly output truncation helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .rexdb import RexDatabase


def paginate_items(
    items: list[Any], offset: int = 0, limit: int = 50
) -> dict[str, Any]:
    """Return a deterministic paginated slice with cursor metadata."""
    safe_offset = max(0, offset)
    safe_limit = max(1, min(limit, 500))
    total = len(items)
    sliced = items[safe_offset : safe_offset + safe_limit]
    has_more = (safe_offset + len(sliced)) < total
    return {
        "items": sliced,
        "total": total,
        "offset": safe_offset,
        "limit": safe_limit,
        "returned": len(sliced),
        "has_more": has_more,
        "next_offset": safe_offset + len(sliced) if has_more else None,
    }


def truncate_text(
    text: str,
    max_chars: int = 8000,
    db: "RexDatabase | None" = None,
) -> dict[str, Any]:
    """Truncate long text while optionally caching the full payload in .rexdb."""
    if len(text) <= max_chars:
        return {"text": text, "truncated": False, "total_chars": len(text), "raw_id": None}
    raw_id = db.put_cache(text) if db is not None else None
    preview = text[:max_chars]
    return {
        "text": preview,
        "truncated": True,
        "total_chars": len(text),
        "raw_id": raw_id,
    }
