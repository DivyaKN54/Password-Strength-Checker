"""Unit tests for password policy, entropy, dictionary checks, and classification."""

import unittest
from pathlib import Path

from password_checker import (
    MIN_PASSWORD_LENGTH,
    assess_password,
    calculate_entropy_bits,
    check_password_policy,
    classify_strength,
    is_common_password,
    load_common_passwords,
)


PROJECT_DIRECTORY = Path(__file__).resolve().parent


class PasswordCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.common_passwords = load_common_passwords(PROJECT_DIRECTORY / "common_passwords.txt")

    def test_password_policy_reports_each_missing_requirement(self) -> None:
        result = check_password_policy("onlylowercase")
        self.assertFalse(result["uppercase"])
        self.assertFalse(result["digit"])
        self.assertFalse(result["special"])
        self.assertTrue(result["lowercase"])
        self.assertTrue(result["minimum_length"])

    def test_entropy_is_length_times_log2_of_character_pool(self) -> None:
        self.assertAlmostEqual(calculate_entropy_bits("abcdef"), 6 * 4.700439718, places=6)
        self.assertEqual(calculate_entropy_bits(""), 0.0)

    def test_common_password_lookup_is_case_insensitive(self) -> None:
        self.assertTrue(is_common_password("PASSWORD", self.common_passwords))
        self.assertFalse(is_common_password("not-a-common-password", self.common_passwords))

    def test_weak_sample_is_classified_as_weak(self) -> None:
        result = assess_password("password", self.common_passwords)
        self.assertEqual(result["strength"], "Weak")
        self.assertTrue(result["dictionary_match"])

    def test_moderate_sample_is_classified_as_moderate(self) -> None:
        result = assess_password("Ab3!xY7q", self.common_passwords)
        self.assertEqual(result["strength"], "Moderate")
        self.assertFalse(result["policy"]["minimum_length"])

    def test_strong_sample_is_classified_as_strong(self) -> None:
        result = assess_password("r8!Qv4#Lm2@x", self.common_passwords)
        self.assertEqual(result["length"], MIN_PASSWORD_LENGTH)
        self.assertEqual(result["strength"], "Strong")

    def test_exceptional_sample_is_classified_as_exceptional(self) -> None:
        result = assess_password("G7!rQ2#vM9@xL", self.common_passwords)
        self.assertEqual(result["strength"], "Exceptional")
        self.assertTrue(all(result["policy"].values()))

    def test_missing_policy_requirement_caps_strength_at_moderate(self) -> None:
        password = "aaaaaaaaaaaaaaaaaaaa"
        entropy = calculate_entropy_bits(password)
        policy = check_password_policy(password)
        result = classify_strength(password, entropy, policy, False)
        self.assertEqual(result, "Moderate")


if __name__ == "__main__":
    unittest.main()
