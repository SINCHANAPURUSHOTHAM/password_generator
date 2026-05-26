"""
core/rules.py
-------------
Custom rule engine — define named rules/profiles and apply them to generation.

A 'Rule' is a named preset (PasswordConfig) that can be saved, loaded,
and selected by name in the CLI. Profiles are persisted to a local JSON file.
"""

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from core.generator import PasswordConfig

PROFILES_FILE = Path.home() / ".password_generator_profiles.json"


# Built-in rule presets
BUILTIN_RULES: dict[str, PasswordConfig] = {
    "default": PasswordConfig(length=16),

    "strong": PasswordConfig(
        length=20,
        use_uppercase=True, use_lowercase=True,
        use_digits=True, use_symbols=True,
        min_uppercase=2, min_lowercase=2,
        min_digits=2, min_symbols=2,
        exclude_ambiguous=True,
    ),

    "memorable": PasswordConfig(
        length=14,
        use_uppercase=True, use_lowercase=True,
        use_digits=True, use_symbols=False,
        exclude_ambiguous=True,
        no_sequential=True,
    ),

    "web-safe": PasswordConfig(
        length=18,
        use_uppercase=True, use_lowercase=True,
        use_digits=True, use_symbols=True,
        custom_symbols="!@#$%-_",  # Symbols safe in URLs/forms
        exclude_ambiguous=True,
    ),

    "numeric-pin": PasswordConfig(
        length=6,
        use_uppercase=False, use_lowercase=False,
        use_digits=True, use_symbols=False,
        no_repeating=True,
    ),

    "max-security": PasswordConfig(
        length=32,
        use_uppercase=True, use_lowercase=True,
        use_digits=True, use_symbols=True,
        min_uppercase=4, min_lowercase=4,
        min_digits=4, min_symbols=4,
        no_repeating=True,
    ),
}


class RuleManager:
    """Manages built-in and user-defined password profiles."""

    def __init__(self):
        self._user_profiles: dict[str, dict] = {}
        self._load_profiles()

    def _load_profiles(self):
        if PROFILES_FILE.exists():
            try:
                with open(PROFILES_FILE) as f:
                    self._user_profiles = json.load(f)
            except (json.JSONDecodeError, IOError):
                self._user_profiles = {}

    def _save_profiles(self):
        with open(PROFILES_FILE, "w") as f:
            json.dump(self._user_profiles, f, indent=2)

    def list_rules(self) -> dict[str, str]:
        """Return {name: description} for all rules."""
        result = {name: "Built-in preset" for name in BUILTIN_RULES}
        result.update({name: "User-defined" for name in self._user_profiles})
        return result

    def get_rule(self, name: str) -> PasswordConfig:
        """Retrieve a rule by name (built-in or user-defined)."""
        if name in BUILTIN_RULES:
            return BUILTIN_RULES[name]
        if name in self._user_profiles:
            data = self._user_profiles[name]
            return PasswordConfig(**data)
        raise KeyError(f"No rule named '{name}' found.")

    def save_rule(self, name: str, config: PasswordConfig):
        """Save a user-defined rule."""
        if name in BUILTIN_RULES:
            raise ValueError(f"Cannot overwrite built-in rule '{name}'.")
        self._user_profiles[name] = asdict(config)
        self._save_profiles()

    def delete_rule(self, name: str):
        """Delete a user-defined rule."""
        if name in BUILTIN_RULES:
            raise ValueError(f"Cannot delete built-in rule '{name}'.")
        if name not in self._user_profiles:
            raise KeyError(f"No user rule named '{name}'.")
        del self._user_profiles[name]
        self._save_profiles()