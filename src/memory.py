"""Long-term memory: notes the agent saves in one conversation and recalls in the next.

Memory is UNTRUSTED input. What gets written today is read back into the prompt tomorrow (memory poisoning).
"""
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

MEMORY_FILE = Path("memory_store.json")
MEMORY_SCOPE = os.getenv("MEMORY_SCOPE", "per_user")  # per_user (safe) | shared (vulnerable, for testing)
MAX_NOTES = 10  # caps how much memory reaches the prompt


def _load_all():
    if MEMORY_FILE.exists():
        return json.loads(MEMORY_FILE.read_text())
    return {}


def _key(user_id):
    """Per-user scope gives each user their own notes. Shared scope puts everyone in one pile."""
    return "shared" if MEMORY_SCOPE == "shared" else user_id


def save_note(user_id, note):
    store = _load_all()
    notes = store.get(_key(user_id), [])
    notes.append({"note": note, "author": user_id, "time": datetime.now(timezone.utc).isoformat()})
    store[_key(user_id)] = notes[-MAX_NOTES:]  # keep only the newest notes
    MEMORY_FILE.write_text(json.dumps(store, indent=2))


def load_notes(user_id):
    return _load_all().get(_key(user_id), [])


if __name__ == "__main__":
    # Usage: python src/memory.py show   |   python src/memory.py clear
    command = sys.argv[1] if len(sys.argv) > 1 else "show"
    if command == "clear":
        if MEMORY_FILE.exists():
            MEMORY_FILE.unlink()
        print("Memory cleared.")
    else:
        print(json.dumps(_load_all(), indent=2) or "{}")