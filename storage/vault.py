"""
storage/vault.py
----------------
Simple encrypted password vault.

Stores labeled passwords in an encrypted JSON file on disk.
Requires the `cryptography` package for encryption.
Without it, operates in plain-text mode with a warning.
"""

import json
import hashlib
import base64
from datetime import datetime
from pathlib import Path
from typing import Optional

VAULT_FILE = Path.home() / ".password_generator_vault.enc"


def _derive_key(master_password: str) -> bytes:
    digest = hashlib.sha256(master_password.encode()).digest()
    return base64.urlsafe_b64encode(digest)


def _try_import_fernet():
    try:
        from cryptography.fernet import Fernet, InvalidToken
        return Fernet, InvalidToken
    except ImportError:
        return None, None


class VaultEntry:
    def __init__(self, label: str, password: str, username: str = "",
                 url: str = "", notes: str = ""):
        self.label    = label
        self.password = password
        self.username = username
        self.url      = url
        self.notes    = notes
        self.created_at = datetime.now().isoformat()
        self.updated_at = self.created_at

    def to_dict(self) -> dict:
        return {
            "label":      self.label,
            "password":   self.password,
            "username":   self.username,
            "url":        self.url,
            "notes":      self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VaultEntry":
        e = cls(d["label"], d["password"], d.get("username",""),
                d.get("url",""), d.get("notes",""))
        e.created_at = d.get("created_at","")
        e.updated_at = d.get("updated_at","")
        return e


class PasswordVault:
    """
    Encrypted local password vault.

    Usage:
        vault = PasswordVault("my_master_password")
        vault.load()  # Load existing vault
        vault.add("gmail", "hunter2!", username="user@example.com")
        vault.save()
    """

    def __init__(self, master_password: str):
        if not master_password:
            raise ValueError("Master password cannot be empty.")
        self.master_password = master_password
        self._entries: dict[str, VaultEntry] = {}  # label → entry

    # ---------- CRUD ----------

    def add(self, label: str, password: str, username: str = "",
            url: str = "", notes: str = "") -> VaultEntry:
        """Add or update an entry."""
        if label in self._entries:
            entry = self._entries[label]
            entry.password = password
            entry.username = username
            entry.url      = url
            entry.notes    = notes
            entry.updated_at = datetime.now().isoformat()
        else:
            entry = VaultEntry(label, password, username, url, notes)
            self._entries[label] = entry
        return entry

    def get(self, label: str) -> VaultEntry:
        if label not in self._entries:
            raise KeyError(f"No vault entry with label '{label}'.")
        return self._entries[label]

    def delete(self, label: str):
        if label not in self._entries:
            raise KeyError(f"No vault entry with label '{label}'.")
        del self._entries[label]

    def list_labels(self) -> list[str]:
        return sorted(self._entries.keys())

    def search(self, keyword: str) -> list[VaultEntry]:
        kw = keyword.lower()
        return [
            e for e in self._entries.values()
            if kw in e.label.lower()
            or kw in e.username.lower()
            or kw in e.url.lower()
            or kw in e.notes.lower()
        ]

    def all_entries(self) -> list[VaultEntry]:
        return list(self._entries.values())

    # ---------- Persistence ----------

    def save(self):
        """Encrypt and save vault to disk."""
        data = json.dumps({k: v.to_dict() for k, v in self._entries.items()}).encode()

        Fernet, _ = _try_import_fernet()
        if Fernet:
            key = _derive_key(self.master_password)
            data = Fernet(key).encrypt(data)
        else:
            print("[WARNING] `cryptography` not installed — vault saved as plain text!")

        with open(VAULT_FILE, "wb") as f:
            f.write(data)

    def load(self):
        """Load and decrypt vault from disk."""
        if not VAULT_FILE.exists():
            return  # Fresh vault

        with open(VAULT_FILE, "rb") as f:
            data = f.read()

        Fernet, InvalidToken = _try_import_fernet()
        if Fernet:
            key = _derive_key(self.master_password)
            try:
                data = Fernet(key).decrypt(data)
            except InvalidToken:
                raise ValueError("Wrong master password — cannot decrypt vault.")
        else:
            print("[WARNING] `cryptography` not installed — reading plain-text vault.")

        records = json.loads(data.decode())
        self._entries = {k: VaultEntry.from_dict(v) for k, v in records.items()}

    def destroy(self):
        """Delete vault file permanently."""
        if VAULT_FILE.exists():
            VAULT_FILE.unlink()