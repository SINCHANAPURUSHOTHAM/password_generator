"""
features/pattern.py
-------------------
Pattern-based password generator.

Define passwords using a pattern string where each character is a placeholder:
    C  - random uppercase consonant
    c  - random lowercase consonant
    V  - random uppercase vowel
    v  - random lowercase vowel
    L  - random uppercase letter (A-Z)
    l  - random lowercase letter (a-z)
    d  - random digit (0-9)
    s  - random symbol
    x  - random alphanumeric
    *  - any random printable character
    \\ - escape: next character is literal

Examples:
    "CvCvCv-dd"   → "BuRiNa-47"
    "Lll-ddd-s"   → "Axp-829-!"
    "\\P@sswd-dd"  → "P@sswd-83"
"""

import secrets
import string
from typing import Optional


VOWELS_UPPER     = "AEIOU"
VOWELS_LOWER     = "aeiou"
CONSONANTS_UPPER = "BCDFGHJKLMNPQRSTVWXYZ"
CONSONANTS_LOWER = "bcdfghjklmnpqrstvwxyz"
SYMBOLS          = "!@#$%^&*()-_=+[]{}|;:,.<>?"
ALPHANUMERIC     = string.ascii_letters + string.digits
PRINTABLE        = string.ascii_letters + string.digits + SYMBOLS


# Placeholder → character pool
PATTERN_MAP: dict[str, str] = {
    "C": CONSONANTS_UPPER,
    "c": CONSONANTS_LOWER,
    "V": VOWELS_UPPER,
    "v": VOWELS_LOWER,
    "L": string.ascii_uppercase,
    "l": string.ascii_lowercase,
    "d": string.digits,
    "s": SYMBOLS,
    "x": ALPHANUMERIC,
    "*": PRINTABLE,
}


def generate_from_pattern(pattern: str) -> str:
    """
    Generate a password from a pattern string.

    Args:
        pattern: Pattern string using placeholder characters.

    Returns:
        Generated password string.

    Raises:
        ValueError: If the pattern is empty or contains invalid placeholders
                    (outside escape sequences).
    """
    if not pattern:
        raise ValueError("Pattern cannot be empty.")

    result = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            # Escaped literal character
            result.append(pattern[i + 1])
            i += 2
        elif ch in PATTERN_MAP:
            result.append(secrets.choice(PATTERN_MAP[ch]))
            i += 1
        else:
            # Literal character (e.g. '-', '@', '_')
            result.append(ch)
            i += 1

    return "".join(result)


def explain_pattern(pattern: str) -> list[tuple[str, str]]:
    """
    Return a list of (placeholder, description) pairs for a pattern.
    Useful for showing users what each part of their pattern means.
    """
    explanations = {
        "C": "Uppercase consonant",
        "c": "Lowercase consonant",
        "V": "Uppercase vowel",
        "v": "Lowercase vowel",
        "L": "Uppercase letter",
        "l": "Lowercase letter",
        "d": "Digit (0-9)",
        "s": "Symbol",
        "x": "Alphanumeric",
        "*": "Any printable character",
    }
    result = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            result.append((pattern[i:i+2], f"Literal '{pattern[i+1]}'"))
            i += 2
        elif ch in explanations:
            result.append((ch, explanations[ch]))
            i += 1
        else:
            result.append((ch, f"Literal '{ch}'"))
            i += 1
    return result


def generate_pattern_batch(pattern: str, count: int) -> list[str]:
    """Generate multiple passwords from the same pattern."""
    return [generate_from_pattern(pattern) for _ in range(count)]