"""Administrative CLI for initializing/migrating the DB and provisioning accounts safely.

Examples:
    python -m app.cli init-db
    python -m app.cli create-user --username admin --role admin
    python -m app.cli create-agent --name windows-agent-1
"""

from __future__ import annotations

import argparse
import getpass
import sys

from app.config import get_settings
from app.database import init_db
from app.repositories.repository import DuplicateUserError, Repository
from app.schemas import UserRole
from app.security import generate_agent_api_key, hash_password


def _cmd_init_db() -> int:
    settings = get_settings()
    db_path = settings.resolved_database_path()
    init_db(
        db_path,
        default_mode=settings.default_mode,
        periodic_interval_minutes=settings.periodic_interval_minutes,
        auto_block_threshold=settings.auto_block_threshold,
        warn_threshold=settings.warn_threshold,
        seed_demo_evidence=settings.seed_demo_evidence,
        busy_timeout_ms=settings.sqlite_busy_timeout_ms,
        backup_before_migration=settings.backup_before_migration,
    )
    print(f"Database initialized and migrated at: {db_path}")
    return 0


def _cmd_create_user(username: str, role: str, password: str | None) -> int:
    settings = get_settings()
    db_path = settings.resolved_database_path()
    init_db(db_path, seed_demo_evidence=settings.seed_demo_evidence)
    repo = Repository(db_path, busy_timeout_ms=settings.sqlite_busy_timeout_ms)

    pwd = password or getpass.getpass(f"Password for '{username}' (min 8 chars): ")
    if len(pwd) < 8:
        print("Error: password must be at least 8 characters.", file=sys.stderr)
        return 1

    try:
        user = repo.create_user(
            username=username.strip().lower(),
            password_hash=hash_password(pwd),
            role=UserRole(role),
        )
    except DuplicateUserError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Created user id={user.id} username='{user.username}' role='{user.role.value}'")
    return 0


def _cmd_create_agent(agent_name: str, created_by: str) -> int:
    settings = get_settings()
    db_path = settings.resolved_database_path()
    init_db(db_path, seed_demo_evidence=settings.seed_demo_evidence)
    repo = Repository(db_path, busy_timeout_ms=settings.sqlite_busy_timeout_ms)

    raw_key, key_prefix, key_hash = generate_agent_api_key()
    try:
        agent = repo.create_monitoring_agent(
            agent_name=agent_name.strip().lower(),
            key_prefix=key_prefix,
            api_key_hash=key_hash,
            created_by=created_by,
        )
    except DuplicateUserError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Registered monitoring agent id={agent.id} name='{agent.agent_name}'")
    print("Store this API key securely (it will not be shown again):")
    print(f"X-Agent-Key: {raw_key}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel Rural X Backend CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Run safe SQLite migrations and initialize default settings")

    p_user = sub.add_parser("create-user", help="Create a user with Argon2id password hashing")
    p_user.add_argument("--username", required=True)
    p_user.add_argument("--role", choices=[r.value for r in UserRole], default=UserRole.ADMIN.value)
    p_user.add_argument("--password", default=None, help="Optional password (omit to prompt interactively)")

    p_agent = sub.add_parser("create-agent", help="Issue an API key for a Person 5 monitoring agent")
    p_agent.add_argument("--name", required=True, help="Unique monitoring agent name")
    p_agent.add_argument("--created-by", default="cli_admin")

    args = parser.parse_args(argv)
    if args.command == "init-db":
        return _cmd_init_db()
    if args.command == "create-user":
        return _cmd_create_user(args.username, args.role, args.password)
    if args.command == "create-agent":
        return _cmd_create_agent(args.name, args.created_by)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
