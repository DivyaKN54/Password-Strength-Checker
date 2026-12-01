#!/usr/bin/env python3
"""A privacy-conscious, local password strength checker.

Passwords are entered with getpass so they are not echoed in an interactive
terminal. The checker does not save passwords or send them over a network.
"""

from __future__ import annotations

import getpass
import math
import string
import sys
from pathlib import Path
from typing import Final

MIN_PASSWORD_LENGTH: Final[int] = 12
MIN_LENGTH_FOR_NON_WEAK: Final[int] = 8
ASCII_SPECIAL_CHARACTERS: Final[str] = string.punctuation
PASSWORDS_FILE: Final[Path] = Path(__file__).with_name("common_passwords.txt")

POLICY_LABELS: Final[dict[str, str]] = {
    "minimum_length": f"At least {MIN_PASSWORD_LENGTH} characters",
    "uppercase": "At least one uppercase letter (A-Z)",
    "lowercase": "At least one lowercase letter (a-z)",
    "digit": "At least one digit (0-9)",
    "special": "At least one special character",
}


def load_common_passwords(path: Path = PASSWORDS_FILE) -> set[str]:
    """Load a small local list of common weak passwords, normalized for lookup."""
    with path.open("r", encoding="utf-8") as password_file:
        return {
            line.strip().casefold()
            for line in password_file
            if line.strip() and not line.lstrip().startswith("#")
        }


def check_password_policy(password: str) -> dict[str, bool]:
    """Return whether the password meets each requested password policy rule."""
    return {
        "minimum_length": len(password) >= MIN_PASSWORD_LENGTH,
        "uppercase": any(character in string.ascii_uppercase for character in password),
        "lowercase": any(character in string.ascii_lowercase for character in password),
        "digit": any(character in string.digits for character in password),
        "special": any(character in ASCII_SPECIAL_CHARACTERS for character in password),
    }


def estimate_character_set_size(password: str) -> int:
    """Estimate the alphabet size from the character groups present in a password.

    This is a conventional upper-bound estimate, not a measure of how randomly
    the password was actually chosen. Extended Unicode characters are counted
    conservatively as distinct observed characters.
    """
    pool_size = 0
    if any(character in string.ascii_lowercase for character in password):
        pool_size += 26
    if any(character in string.ascii_uppercase for character in password):
        pool_size += 26
    if any(character in string.digits for character in password):
        pool_size += 10
    if any(character in ASCII_SPECIAL_CHARACTERS for character in password):
        pool_size += len(ASCII_SPECIAL_CHARACTERS)
    if any(character.isspace() for character in password):
        pool_size += 1

    extended_characters = {
        character
        for character in password
        if ord(character) > 127 and not character.isspace()
    }
    pool_size += len(extended_characters)
    return pool_size


def calculate_entropy_bits(password: str) -> float:
    """Estimate entropy as length * log2(the estimated character-set size)."""
    pool_size = estimate_character_set_size(password)
    if not password or pool_size == 0:
        return 0.0
    return len(password) * math.log2(pool_size)


def is_common_password(password: str, common_passwords: set[str]) -> bool:
    """Check for an exact, case-insensitive match in the local weak-password list."""
    return password.casefold() in common_passwords


def classify_strength(
    password: str,
    entropy_bits: float,
    policy_results: dict[str, bool],
    dictionary_match: bool,
) -> str:
    """Classify strength using estimated entropy and policy/dictionary checks.

    A listed common password or a password shorter than eight characters is
    always Weak. Missing any policy rule caps the result at Moderate.
    """
    if dictionary_match or len(password) < MIN_LENGTH_FOR_NON_WEAK or entropy_bits < 40:
        return "Weak"
    if entropy_bits < 60 or not all(policy_results.values()):
        return "Moderate"
    if entropy_bits < 80:
        return "Strong"
    return "Exceptional"


def build_recommendations(
    policy_results: dict[str, bool], dictionary_match: bool, strength: str
) -> list[str]:
    """Create practical next steps based on the assessment."""
    recommendations: list[str] = []
    if dictionary_match:
        recommendations.append(
            "Replace this password; it appears in the local common-password list."
        )
    for key, label in POLICY_LABELS.items():
        if not policy_results[key]:
            recommendations.append(f"Add {label.lower()}.")
    if strength == "Weak" and not dictionary_match:
        recommendations.append(
            "Use a longer, less predictable password; aim for at least 12 characters."
        )
    elif strength == "Moderate":
        recommendations.append(
            "Increase length and meet every policy requirement to improve the assessment."
        )
    elif strength in {"Strong", "Exceptional"}:
        recommendations.append(
            "Keep it unique to this account and store it in a trusted password manager."
        )
    if not recommendations:
        recommendations.append(
            "No policy gaps found. Use a unique password and consider a password manager."
        )
    return recommendations


def format_assessment(
    password: str,
    policy_results: dict[str, bool],
    entropy_bits: float,
    dictionary_match: bool,
    strength: str,
    dictionary_available: bool = True,
) -> str:
    """Render a clear report without ever including the password itself."""
    recommendations = build_recommendations(policy_results, dictionary_match, strength)
    lines = [
        "PASSWORD SECURITY ASSESSMENT",
        "=" * 29,
        f"Password length: {len(password)} characters",
        "",
        "Policy requirements:",
    ]
    for key, label in POLICY_LABELS.items():
        status = "PASS" if policy_results[key] else "MISSING"
        lines.append(f"  [{status}] {label}")

    lines.extend(
        [
            "",
            f"Estimated entropy: {entropy_bits:.1f} bits",
            "  (length and observed character-set estimate; not a guarantee of randomness)",
        ]
    )
    if dictionary_available:
        dictionary_status = "MATCH — known weak password" if dictionary_match else "No match found"
        lines.append(f"Local common-password check: {dictionary_status}")
    else:
        lines.append("Local common-password check: UNAVAILABLE — list file could not be loaded")
    lines.extend([f"Overall strength: {strength.upper()}", "", "Recommendations:"])
    lines.extend(f"  - {recommendation}" for recommendation in recommendations)
    lines.extend(
        [
            "",
            "Privacy: the password is evaluated locally and is not saved or transmitted.",
        ]
    )
    return "\n".join(lines)


def assess_password(password: str, common_passwords: set[str]) -> dict[str, object]:
    """Run all checks and return structured results for the CLI and tests."""
    policy_results = check_password_policy(password)
    entropy_bits = calculate_entropy_bits(password)
    dictionary_match = is_common_password(password, common_passwords)
    strength = classify_strength(password, entropy_bits, policy_results, dictionary_match)
    return {
        "length": len(password),
        "policy": policy_results,
        "entropy_bits": entropy_bits,
        "dictionary_match": dictionary_match,
        "strength": strength,
        "recommendations": build_recommendations(policy_results, dictionary_match, strength),
    }


def main() -> int:
    """Run the interactive command-line program."""
    if not sys.stdin.isatty():
        print(
            "For privacy, run this program in an interactive terminal so the password can be hidden.",
            file=sys.stderr,
        )
        return 2

    try:
        common_passwords = load_common_passwords()
        dictionary_available = True
    except OSError as error:
        common_passwords = set()
        dictionary_available = False
        print(f"Notice: could not read local password list ({error}).", file=sys.stderr)

    try:
        password = getpass.getpass("Enter a password to check (input is hidden): ")
    except (EOFError, OSError):
        print("Could not read password input. Please try again in a terminal.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nAssessment cancelled.")
        return 130

    if not password:
        print("No password entered. Please run the checker again with a non-empty password.", file=sys.stderr)
        return 2

    policy_results = check_password_policy(password)
    entropy_bits = calculate_entropy_bits(password)
    dictionary_match = is_common_password(password, common_passwords)
    strength = classify_strength(password, entropy_bits, policy_results, dictionary_match)
    print(
        format_assessment(
            password,
            policy_results,
            entropy_bits,
            dictionary_match,
            strength,
            dictionary_available,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
