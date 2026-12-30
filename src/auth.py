import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path


SESSION_COOKIE_NAME = "teacher_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_HASH_ITERATIONS = 600_000


class TeacherConfigError(RuntimeError):
    pass


def teacher_config_path():
    configured_path = os.environ.get("TEACHER_CONFIG_PATH")
    if configured_path:
        return Path(configured_path)
    return Path(__file__).with_name("teachers.json")


def create_password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}${salt.hex()}${digest.hex()}"


def _parse_password_hash(encoded_hash):
    try:
        algorithm, iteration_text, salt_text, digest_text = encoded_hash.split("$")
        iterations = int(iteration_text)
        salt = bytes.fromhex(salt_text)
        expected_digest = bytes.fromhex(digest_text)
    except (AttributeError, ValueError) as exc:
        raise TeacherConfigError("A teacher password hash is malformed.") from exc

    if (
        algorithm != "pbkdf2_sha256"
        or not 100_000 <= iterations <= 2_000_000
        or len(salt) < 16
        or len(expected_digest) != hashlib.sha256().digest_size
    ):
        raise TeacherConfigError("A teacher password hash is malformed.")

    return iterations, salt, expected_digest


def verify_password(password, encoded_hash):
    iterations, salt, expected_digest = _parse_password_hash(encoded_hash)
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def load_teacher_config(path=None):
    config_path = Path(path) if path is not None else teacher_config_path()
    try:
        raw_config = config_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise TeacherConfigError(
            "Teacher login is not configured. Run "
            "`python -m src.manage_teachers add <username>` first."
        ) from exc
    except OSError as exc:
        raise TeacherConfigError("The teacher credential file cannot be read.") from exc

    try:
        config = json.loads(raw_config)
    except json.JSONDecodeError as exc:
        raise TeacherConfigError("The teacher credential file is not valid JSON.") from exc

    if not isinstance(config, dict):
        raise TeacherConfigError("The teacher credential file has an invalid structure.")

    session_secret = config.get("session_secret")
    teachers = config.get("teachers")
    if not isinstance(session_secret, str) or len(session_secret) < 32:
        raise TeacherConfigError("The teacher session secret is missing or invalid.")
    if not isinstance(teachers, list):
        raise TeacherConfigError("The teacher list is missing or invalid.")

    usernames = set()
    for teacher in teachers:
        if not isinstance(teacher, dict):
            raise TeacherConfigError("A teacher entry has an invalid structure.")
        username = teacher.get("username")
        password_hash = teacher.get("password_hash")
        if not isinstance(username, str) or not username.strip():
            raise TeacherConfigError("A teacher username is missing or invalid.")
        if username in usernames:
            raise TeacherConfigError("Teacher usernames must be unique.")
        if not isinstance(password_hash, str):
            raise TeacherConfigError("A teacher password hash is missing or invalid.")
        _parse_password_hash(password_hash)
        usernames.add(username)

    return config


def verify_teacher_credentials(username, password, config):
    for teacher in config["teachers"]:
        if hmac.compare_digest(
            teacher["username"].encode("utf-8"),
            username.encode("utf-8"),
        ):
            return verify_password(password, teacher["password_hash"])

    hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes(16),
        PASSWORD_HASH_ITERATIONS,
    )
    return False


def create_session_token(username, session_secret, now=None):
    current_time = int(time.time() if now is None else now)
    payload = json.dumps(
        {"username": username, "expires_at": current_time + SESSION_TTL_SECONDS},
        separators=(",", ":"),
    ).encode("utf-8")
    encoded_payload = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signature = hmac.new(
        session_secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{encoded_payload}.{signature}"


def read_session_token(token, session_secret, now=None):
    if not isinstance(token, str) or not token:
        return None

    try:
        encoded_payload, signature = token.split(".", 1)
        expected_signature = hmac.new(
            session_secret.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            return None

        padding = "=" * (-len(encoded_payload) % 4)
        payload = json.loads(
            base64.urlsafe_b64decode(encoded_payload + padding).decode("utf-8")
        )
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        return None

    username = payload.get("username") if isinstance(payload, dict) else None
    expires_at = payload.get("expires_at") if isinstance(payload, dict) else None
    current_time = int(time.time() if now is None else now)
    if (
        not isinstance(username, str)
        or not username
        or type(expires_at) is not int
        or expires_at <= current_time
    ):
        return None

    return username
