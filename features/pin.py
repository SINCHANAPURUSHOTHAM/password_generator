"""
features/pin.py
---------------
Secure PIN and numeric code generator with quality checks.
"""

import secrets
import string


def generate_pin(
    length: int = 6,
    no_repeating: bool = True,
    no_sequential: bool = True,
    grouped: bool = False,
    group_size: int = 3,
    separator: str = "-",
) -> str:
    """
    Generate a cryptographically secure PIN.

    Args:
        length:       Number of digits.
        no_repeating: Disallow 3+ consecutive identical digits.
        no_sequential: Disallow sequential runs (123, 456, 987).
        grouped:      Format output in groups (e.g. 123-456).
        group_size:   Digits per group (used when grouped=True).
        separator:    Separator between groups.

    Returns:
        PIN string.
    """
    if length < 1:
        raise ValueError("PIN length must be at least 1.")

    digits_pool = list(string.digits)
    max_attempts = 10_000

    for _ in range(max_attempts):
        pin = [secrets.choice(digits_pool) for _ in range(length)]

        if no_repeating and _has_repeating(pin):
            continue
        if no_sequential and _has_sequential(pin):
            continue

        result = "".join(pin)
        if grouped and length > group_size:
            result = _group_string(result, group_size, separator)
        return result

    raise RuntimeError(
        f"Could not generate a valid PIN with given constraints after {max_attempts} attempts. "
        "Try relaxing the constraints."
    )


def _has_repeating(digits: list[str], run: int = 3) -> bool:
    """Check if a digit list has `run` or more consecutive identical digits."""
    count = 1
    for i in range(1, len(digits)):
        if digits[i] == digits[i - 1]:
            count += 1
            if count >= run:
                return True
        else:
            count = 1
    return False


def _has_sequential(digits: list[str]) -> bool:
    """Check for ascending or descending sequential runs of 3+."""
    for i in range(len(digits) - 2):
        a, b, c = int(digits[i]), int(digits[i+1]), int(digits[i+2])
        if (b - a == 1 and c - b == 1) or (a - b == 1 and b - c == 1):
            return True
    return False


def _group_string(s: str, group_size: int, sep: str) -> str:
    """Split string into groups separated by sep."""
    return sep.join(s[i:i+group_size] for i in range(0, len(s), group_size))


def generate_otp(length: int = 6) -> str:
    """Generate a time-independent numeric OTP (alias for simple PIN)."""
    return "".join(secrets.choice(string.digits) for _ in range(length))