import json
import tempfile
import unittest
from pathlib import Path

from src.auth import (
    TeacherConfigError,
    create_password_hash,
    create_session_token,
    load_teacher_config,
    read_session_token,
    verify_password,
    verify_teacher_credentials,
)


class AuthenticationTests(unittest.TestCase):
    def test_password_hash_verifies_only_the_original_password(self):
        password_hash = create_password_hash("correct horse battery staple")

        self.assertTrue(verify_password("correct horse battery staple", password_hash))
        self.assertFalse(verify_password("wrong password", password_hash))

    def test_teacher_config_loads_hashed_credentials(self):
        password_hash = create_password_hash("teacher-secret")
        config = {
            "session_secret": "s" * 48,
            "teachers": [
                {"username": "teacher", "password_hash": password_hash},
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "teachers.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")

            loaded_config = load_teacher_config(config_path)

        self.assertTrue(
            verify_teacher_credentials("teacher", "teacher-secret", loaded_config)
        )
        self.assertFalse(
            verify_teacher_credentials("teacher", "wrong password", loaded_config)
        )
        self.assertFalse(
            verify_teacher_credentials("unknown", "teacher-secret", loaded_config)
        )

    def test_missing_teacher_config_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "missing.json"

            with self.assertRaises(TeacherConfigError):
                load_teacher_config(config_path)

    def test_session_token_rejects_tampering_and_expiration(self):
        secret = "session-secret-" * 4
        token = create_session_token("teacher", secret, now=100)

        self.assertEqual(read_session_token(token, secret, now=101), "teacher")
        self.assertIsNone(read_session_token(token + "tampered", secret, now=101))
        self.assertIsNone(read_session_token(token, secret, now=100 + 8 * 60 * 60))
