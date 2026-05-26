"""
features/pronounceable.py
--------------------------
Generates pronounceable (human-friendly) passwords using syllable patterns.

These are easier to memorize while still being random.
Pattern: consonant-vowel-consonant sequences.

Example: "BaZiMuFe#7"
"""

import secrets
import string

VOWELS     = list("aeiou")
CONSONANTS = list("bcdfghjklmnprstvwxyz")
DIGITS     = list(string.digits)
SYMBOLS    = list("!@#$%&*")


def _syllable() -> str:
    """Generate a single CV (consonant-vowel) syllable."""
    return secrets.choice(CONSONANTS) + secrets.choice(VOWELS)


def _cvc_syllable() -> str:
    """Generate a CVC (consonant-vowel-consonant) syllable."""
    return (
        secrets.choice(CONSONANTS) +
        secrets.choice(VOWELS) +
        secrets.choice(CONSONANTS)
    )


def generate_pronounceable(
    syllables: int = 3,
    pattern: str = "cv",          # "cv" | "cvc" | "mixed"
    capitalize: bool = True,
    add_digits: int = 2,
    add_symbols: int = 1,
) -> str:
    """
    Generate a pronounceable password.

    Args:
        syllables:    Number of syllables.
        pattern:      Syllable pattern: 'cv', 'cvc', or 'mixed'.
        capitalize:   Capitalize the first letter.
        add_digits:   Number of digits to append.
        add_symbols:  Number of symbols to append.

    Returns:
        A pronounceable password string.

    Example:
        >>> generate_pronounceable(3, 'cv', capitalize=True, add_digits=2, add_symbols=1)
        'BuraneFi42!'
    """
    if syllables < 1:
        raise ValueError("syllables must be at least 1.")

    parts = []
    for _ in range(syllables):
        if pattern == "cvc":
            parts.append(_cvc_syllable())
        elif pattern == "mixed":
            parts.append(_cvc_syllable() if secrets.randbelow(2) else _syllable())
        else:  # "cv"
            parts.append(_syllable())

    word = "".join(parts)

    if capitalize:
        word = word.capitalize()

    # Append random digits
    for _ in range(add_digits):
        word += secrets.choice(DIGITS)

    # Append random symbols
    for _ in range(add_symbols):
        word += secrets.choice(SYMBOLS)

    return word


def generate_pronounceable_batch(
    count: int,
    syllables: int = 3,
    pattern: str = "cv",
    capitalize: bool = True,
    add_digits: int = 2,
    add_symbols: int = 1,
) -> list[str]:
    """Generate a batch of pronounceable passwords."""
    return [
        generate_pronounceable(syllables, pattern, capitalize, add_digits, add_symbols)
        for _ in range(count)
    ]