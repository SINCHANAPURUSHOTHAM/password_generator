"""
storage/history.py
------------------
Session history and persistent encrypted history management.

Uses Fernet symmetric encryption (from the `cryptography` package)
when a master password is provided. Without encryption, history is
stored as plain JSON (session-only by default).
"""

import json
import os
import hashlib
import base64
from datetime import datetime
from pathlib import Path
from typing import Optional

HISTORY_FILE = Path.home() / ".password_generator_history.enc"


def _derive_key(master_password: str) -> bytes:
    """Derive a 32-byte Fernet key from a master password using SHA-256."""
    digest = hashlib.sha256(master_password.encode()).digest()
    return base64.urlsafe_b64encode(digest)


def _try_import_fernet():
    try:
        from cryptography.fernet import Fernet, InvalidToken
        return Fernet, InvalidToken
    except ImportError:
        return None, None


class HistoryEntry:
    """Represents a single history record."""

    def __init__(self, password: str, label: str = "", mode: str = "random",
                 entropy: float = 0.0):
        self.password = password
        self.label = label
        self.mode = mode
        self.entropy = entropy
        self.created_at = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "password": self.password,
            "label": self.label,
            "mode": self.mode,
            "entropy": self.entropy,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HistoryEntry":
        entry = cls(
            password=d["password"],
            label=d.get("label", ""),
            mode=d.get("mode", "random"),
            entropy=d.get("entropy", 0.0),
        )
        entry.created_at = d.get("created_at", "")
        return entry


class PasswordHistory:
    """
    Manages an in-memory + optionally persistent password history.

    If `master_password` is provided, history is encrypted before saving.
    """

    def __init__(self, max_size: int = 100, master_password: Optional[str] = None):
        self.max_size = max_size
        self.master_password = master_password
        self._entries: list[HistoryEntry] = []

    def add(self, password: str, label: str = "", mode: str = "random",
            entropy: float = 0.0):
        """Add a password to in-memory history."""
        entry = HistoryEntry(password, label, mode, entropy)
        self._entries.append(entry)
        if len(self._entries) > self.max_size:
            self._entries.pop(0)

    def all(self) -> list[HistoryEntry]:
        return list(self._entries)

    def last(self, n: int = 10) -> list[HistoryEntry]:
        return self._entries[-n:]

    def clear(self):
        self._entries.clear()

    def search(self, keyword: str) -> list[HistoryEntry]:
        """Search history by label or partial password match."""
        kw = keyword.lower()
        return [e for e in self._entries
                if kw in e.label.lower() or kw in e.password.lower()]

    def save(self):
        """Save history to disk (encrypted if master_password is set)."""
        data = json.dumps([e.to_dict() for e in self._entries]).encode()

        if self.master_password:
            Fernet, _ = _try_import_fernet()
            if Fernet:
                key = _derive_key(self.master_password)
                f = Fernet(key)
                data = f.encrypt(data)
            else:
                raise RuntimeError(
                    "Encryption requested but `cryptography` package is not installed.\n"
                    "Install it with: pip install cryptography"
                )

        with open(HISTORY_FILE, "wb") as fp:
            fp.write(data)

    def load(self):
        """Load history from disk."""
        if not HISTORY_FILE.exists():
            return

        with open(HISTORY_FILE, "rb") as fp:
            data = fp.read()

        if self.master_password:
            Fernet, InvalidToken = _try_import_fernet()
            if not Fernet:
                raise RuntimeError(
                    "Encrypted history found but `cryptography` is not installed.\n"
                    "Install it with: pip install cryptography"
                )
            key = _derive_key(self.master_password)
            try:
                data = Fernet(key).decrypt(data)
            except InvalidToken:
                raise ValueError("Incorrect master password — cannot decrypt history.")

        records = json.loads(data.decode())
        self._entries = [HistoryEntry.from_dict(r) for r in records]

    def delete_file(self):
        """Delete the persistent history file."""
        if HISTORY_FILE.exists():
            HISTORY_FILE.unlink()