"""
core/generator.py
-----------------
Core password generation engine using cryptographically secure randomness.
"""

import secrets
import string
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class PasswordConfig:
    """Configuration for password generation."""
    length: int = 16
    use_uppercase: bool = True
    use_lowercase: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    custom_symbols: Optional[str] = None          # Override default symbol set
    exclude_chars: str = ""                        # Characters to always exclude
    exclude_ambiguous: bool = False                # Exclude l, 1, O, 0, I
    min_uppercase: int = 0
    min_lowercase: int = 0
    min_digits: int = 0
    min_symbols: int = 0
    no_repeating: bool = False                     # No consecutive repeated chars
    no_sequential: bool = False                    # No sequential chars (abc, 123)
    must_include: str = ""                         # Characters that MUST appear
    prefix: str = ""                               # Static prefix
    suffix: str = ""                               # Static suffix

    def validate(self):
        """Raise ValueError if configuration is invalid."""
        if self.length < 1:
            raise ValueError("Password length must be at least 1.")
        min_total = self.min_uppercase + self.min_lowercase + self.min_digits + self.min_symbols
        usable_length = self.length - len(self.prefix) - len(self.suffix)
        if usable_length < 1:
            raise ValueError("Prefix + suffix length exceeds total password length.")
        if min_total > usable_length:
            raise ValueError(
                f"Sum of minimums ({min_total}) exceeds usable length ({usable_length})."
            )
        if not any([self.use_uppercase, self.use_lowercase, self.use_digits, self.use_symbols]):
            raise ValueError("At least one character set must be enabled.")


AMBIGUOUS_CHARS = "lI1O0|"


class PasswordGenerator:
    """
    Cryptographically secure password generator.

    Uses Python's `secrets` module (CSPRNG) for all random selection,
    making it suitable for real-world credential generation.
    """

    DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    def __init__(self, config: Optional[PasswordConfig] = None):
        self.config = config or PasswordConfig()

    def _build_charset(self) -> str:
        """Build the full character pool from config."""
        cfg = self.config
        pool = ""

        if cfg.use_uppercase:
            pool += string.ascii_uppercase
        if cfg.use_lowercase:
            pool += string.ascii_lowercase
        if cfg.use_digits:
            pool += string.digits
        if cfg.use_symbols:
            pool += cfg.custom_symbols if cfg.custom_symbols else self.DEFAULT_SYMBOLS

        # Remove excluded characters
        excluded = set(cfg.exclude_chars)
        if cfg.exclude_ambiguous:
            excluded.update(AMBIGUOUS_CHARS)

        pool = "".join(c for c in pool if c not in excluded)

        if not pool:
            raise ValueError("Character pool is empty after applying exclusions.")

        return pool

    def _enforce_minimums(self, length: int) -> list:
        """
        Pre-fill a list with guaranteed characters for each minimum requirement.
        Returns a list of characters that MUST be in the password.
        """
        cfg = self.config
        guaranteed = []

        def pick_from(chars: str, n: int):
            available = [c for c in chars if c not in set(cfg.exclude_chars)]
            if cfg.exclude_ambiguous:
                available = [c for c in available if c not in AMBIGUOUS_CHARS]
            if len(available) < n:
                raise ValueError(
                    f"Not enough characters in set '{chars[:10]}...' to meet minimum of {n}."
                )
            guaranteed.extend(secrets.choice(available) for _ in range(n))

        if cfg.min_uppercase:
            pick_from(string.ascii_uppercase, cfg.min_uppercase)
        if cfg.min_lowercase:
            pick_from(string.ascii_lowercase, cfg.min_lowercase)
        if cfg.min_digits:
            pick_from(string.digits, cfg.min_digits)
        if cfg.min_symbols:
            syms = cfg.custom_symbols or self.DEFAULT_SYMBOLS
            pick_from(syms, cfg.min_symbols)
        if cfg.must_include:
            for ch in cfg.must_include:
                guaranteed.append(ch)

        return guaranteed

    def _is_sequential(self, a: str, b: str) -> bool:
        """Check if two characters are sequentially adjacent (abc, 123, etc.)."""
        return abs(ord(a) - ord(b)) == 1

    def _generate_core(self, length: int, pool: str, guaranteed: list) -> str:
        """Generate the core password body of given length."""
        cfg = self.config
        remaining = length - len(guaranteed)

        if remaining < 0:
            raise ValueError("Guaranteed characters exceed available password length.")

        # Fill remaining slots from full pool
        filler = [secrets.choice(pool) for _ in range(remaining)]
        chars = guaranteed + filler

        # Shuffle securely
        for i in range(len(chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            chars[i], chars[j] = chars[j], chars[i]

        # Post-shuffle: enforce no_repeating and no_sequential
        if cfg.no_repeating or cfg.no_sequential:
            chars = self._fix_constraints(chars, pool)

        return "".join(chars)

    def _fix_constraints(self, chars: list, pool: str) -> list:
        """Attempt to fix repeating/sequential violations by re-sampling."""
        cfg = self.config
        max_attempts = 1000
        for i in range(1, len(chars)):
            attempts = 0
            while attempts < max_attempts:
                bad_repeat = cfg.no_repeating and chars[i] == chars[i - 1]
                bad_seq = cfg.no_sequential and self._is_sequential(chars[i], chars[i - 1])
                if not bad_repeat and not bad_seq:
                    break
                chars[i] = secrets.choice(pool)
                attempts += 1
        return chars

    def generate(self) -> str:
        """Generate a single password according to the current config."""
        cfg = self.config
        cfg.validate()

        usable_length = cfg.length - len(cfg.prefix) - len(cfg.suffix)
        pool = self._build_charset()
        guaranteed = self._enforce_minimums(usable_length)
        core = self._generate_core(usable_length, pool, guaranteed)

        return cfg.prefix + core + cfg.suffix

    def generate_batch(self, count: int) -> list[str]:
        """Generate multiple unique passwords."""
        if count < 1:
            raise ValueError("Count must be at least 1.")
        results = set()
        max_attempts = count * 10
        attempts = 0
        while len(results) < count and attempts < max_attempts:
            results.add(self.generate())
            attempts += 1
        return list(results)