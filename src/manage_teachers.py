import argparse
import getpass
import json
import os
import secrets

from .auth import (
    TeacherConfigError,
    create_password_hash,
    load_teacher_config,
    teacher_config_path,
)


def main():
    parser = argparse.ArgumentParser(description="Manage assigned teacher accounts.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_parser = subparsers.add_parser("add", help="Add a teacher account")
    add_parser.add_argument("username")
    args = parser.parse_args()

    username = args.username.strip()
    if not username:
        parser.error("username cannot be empty")

    password = getpass.getpass("Teacher password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password:
        parser.error("password cannot be empty")
    if password != confirmation:
        parser.error("passwords do not match")

    config_path = teacher_config_path()
    if config_path.exists():
        try:
            config = load_teacher_config(config_path)
        except TeacherConfigError as exc:
            parser.error(str(exc))
    else:
        config = {
            "session_secret": secrets.token_urlsafe(48),
            "teachers": [],
        }

    if any(teacher["username"] == username for teacher in config["teachers"]):
        parser.error(f"teacher {username!r} already exists")

    config["teachers"].append(
        {
            "username": username,
            "password_hash": create_password_hash(password),
        }
    )
    config_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = config_path.with_name(
        f".{config_path.name}.{secrets.token_hex(8)}.tmp"
    )
    temporary_path.write_text(
        json.dumps(config, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary_path, 0o600)
    temporary_path.replace(config_path)
    os.chmod(config_path, 0o600)
    print(f"Added teacher account {username!r} to {config_path}.")


if __name__ == "__main__":
    main()
