"""
core/strength_checker.py
------------------------
Entropy-based password strength analysis with detailed feedback.
"""

import math
import re
import string
from dataclasses import dataclass
from enum import Enum


class StrengthLevel(Enum):
    VERY_WEAK  = 1
    WEAK       = 2
    FAIR       = 3
    STRONG     = 4
    VERY_STRONG = 5

    def label(self) -> str:
        return self.name.replace("_", " ").title()

    def color(self) -> str:
        """Return Rich color string for terminal display."""
        colors = {
            1: "red",
            2: "dark_orange",
            3: "yellow",
            4: "green",
            5: "bright_green",
        }
        return colors[self.value]


@dataclass
class StrengthReport:
    password: str
    entropy_bits: float
    charset_size: int
    length: int
    level: StrengthLevel
    score: int           # 0-100
    crack_time_display: str
    issues: list[str]
    suggestions: list[str]
    bonuses: list[str]

    def summary(self) -> str:
        return (
            f"Strength : {self.level.label()}\n"
            f"Score    : {self.score}/100\n"
            f"Entropy  : {self.entropy_bits:.1f} bits\n"
            f"Charset  : {self.charset_size} characters\n"
            f"Length   : {self.length}\n"
            f"Crack est: {self.crack_time_display}"
        )


# Common weak passwords / patterns
COMMON_PASSWORDS = {
    "password", "123456", "password1", "qwerty", "abc123",
    "letmein", "monkey", "1234567890", "admin", "welcome",
    "login", "pass", "master", "hello", "shadow",
}

KEYBOARD_WALKS = [
    "qwerty", "asdfgh", "zxcvbn", "qweasd", "1234567890",
    "poiuyt", "lkjhgf",
]

# Guesses per second for crack time estimation (fast offline attack)
GUESSES_PER_SECOND = 1e12  # 1 trillion/sec (GPU cluster)


def _estimate_charset_size(password: str) -> int:
    """Estimate effective character pool size based on character types used."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += 32
    return max(size, 1)


def _crack_time_display(entropy_bits: float) -> str:
    """Convert entropy bits to human-readable crack time estimate."""
    combinations = 2 ** entropy_bits
    seconds = combinations / GUESSES_PER_SECOND

    units = [
        (60,           "seconds"),
        (3600,         "minutes"),
        (86400,        "hours"),
        (86400 * 30,   "days"),
        (86400 * 365,  "months"),
        (86400 * 365 * 1_000,       "years"),
        (86400 * 365 * 1_000_000,   "thousand years"),
        (86400 * 365 * 1_000_000_000, "million years"),
    ]

    if seconds < 1:
        return "< 1 second"

    for threshold, label in reversed(units):
        if seconds >= threshold:
            val = seconds / threshold
            return f"~{val:,.0f} {label}"

    return f"~{seconds:,.0f} seconds"


def _check_patterns(password: str) -> tuple[list[str], list[str]]:
    """Return (issues, bonuses) based on pattern analysis."""
    issues = []
    bonuses = []
    low = password.lower()

    # Common password
    if low in COMMON_PASSWORDS:
        issues.append("This is a commonly used password.")

    # Keyboard walks
    for walk in KEYBOARD_WALKS:
        if walk in low:
            issues.append(f"Contains keyboard walk pattern: '{walk}'.")
            break

    # Repeated characters
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains 3+ consecutive repeated characters.")

    # Sequential numbers
    if re.search(r"(012|123|234|345|456|567|678|789|890)", password):
        issues.append("Contains sequential numeric pattern.")

    # Sequential letters
    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop)", low):
        issues.append("Contains sequential alphabetical pattern.")

    # All same character type
    if password.isdigit():
        issues.append("Password contains only digits.")
    elif password.isalpha():
        issues.append("Password contains only letters.")

    # Leet-speak substitution (basic)
    leet_map = str.maketrans("@3!1|04$7", "aeiiioas7")
    if low.translate(leet_map) in COMMON_PASSWORDS:
        issues.append("Resembles a common password with leet-speak substitution.")

    # Positive patterns
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    if all([has_upper, has_lower, has_digit, has_symbol]):
        bonuses.append("Uses all four character types (upper, lower, digits, symbols).")
    if len(password) >= 20:
        bonuses.append("Length ≥ 20 characters — excellent!")
    if len(password) >= 30:
        bonuses.append("Length ≥ 30 characters — outstanding!")

    return issues, bonuses


def _build_suggestions(password: str, level: StrengthLevel) -> list[str]:
    suggestions = []
    if len(password) < 12:
        suggestions.append("Increase length to at least 12 characters.")
    if len(password) < 16 and level.value < 4:
        suggestions.append("Consider using 16+ characters for stronger security.")
    if not any(c in string.punctuation for c in password):
        suggestions.append("Add symbols (e.g. !@#$%) to increase entropy.")
    if not any(c.isupper() for c in password):
        suggestions.append("Mix in uppercase letters.")
    if not any(c.isdigit() for c in password):
        suggestions.append("Include at least one digit.")
    if level.value < 3:
        suggestions.append("Consider using a passphrase for a memorable yet strong password.")
    return suggestions


def check_strength(password: str) -> StrengthReport:
    """
    Analyze password strength and return a detailed StrengthReport.
    """
    length = len(password)
    charset_size = _estimate_charset_size(password)
    entropy = length * math.log2(charset_size) if charset_size > 1 else 0

    issues, bonuses = _check_patterns(password)

    # Penalty deductions
    penalty = len(issues) * 8

    # Base score from entropy (cap at 80 from entropy alone)
    base_score = min(80, int(entropy / 128 * 80))

    # Length bonus (up to 15 pts)
    length_bonus = min(15, max(0, (length - 8) * 1))

    # Variety bonus (5 pts)
    has_upper  = any(c.isupper()            for c in password)
    has_lower  = any(c.islower()            for c in password)
    has_digit  = any(c.isdigit()            for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    variety_bonus = sum([has_upper, has_lower, has_digit, has_symbol]) * 1

    score = max(0, min(100, base_score + length_bonus + variety_bonus - penalty))

    # Bonus points for long passwords
    score += len(bonuses) * 2
    score = min(100, score)

    # Determine level
    if score < 20:
        level = StrengthLevel.VERY_WEAK
    elif score < 40:
        level = StrengthLevel.WEAK
    elif score < 60:
        level = StrengthLevel.FAIR
    elif score < 80:
        level = StrengthLevel.STRONG
    else:
        level = StrengthLevel.VERY_STRONG

    suggestions = _build_suggestions(password, level)
    crack_time = _crack_time_display(entropy)

    return StrengthReport(
        password=password,
        entropy_bits=round(entropy, 2),
        charset_size=charset_size,
        length=length,
        level=level,
        score=score,
        crack_time_display=crack_time,
        issues=issues,
        suggestions=suggestions,
        bonuses=bonuses,
    )