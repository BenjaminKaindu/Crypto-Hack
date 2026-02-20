"""Findings notes - structured storage for assessment results."""

import json
from datetime import datetime
from pathlib import Path

from src.config import LOOT_DIR

NOTES_PATH = LOOT_DIR / "notes.json"


def _ensure_dir():
    NOTES_PATH.parent.mkdir(parents=True, exist_ok=True)


def _load_notes() -> dict:
    if not NOTES_PATH.exists():
        return {}
    try:
        return json.loads(NOTES_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_notes(data: dict) -> None:
    _ensure_dir()
    NOTES_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def create_note(
    key: str,
    value: str,
    category: str = "finding",
    **kwargs,
) -> None:
    """Create or update a note."""
    data = _load_notes()
    data[key] = {
        "content": value,
        "category": category,
        "created_at": datetime.utcnow().isoformat(),
        **kwargs,
    }
    _save_notes(data)


def get_notes() -> dict:
    """Get all notes."""
    return _load_notes()
