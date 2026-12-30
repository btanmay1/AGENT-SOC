"""Administration commands, run with the database owner's credentials.

    python -m app.cli migrate
    python -m app.cli set-role-passwords
    python -m app.cli create-org --name "Example" --slug example --email owner@example.org
    python -m app.cli add-member --slug example --email analyst@example.org --role analyst

Passwords come from the environment or a prompt, never from arguments, which other users can see.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.audit import chain
from app.core.db import set_tenant
from app.core.security import hash_password
from app.models import Membership, Organisation, User

MIN_PASSWORD = 12
ROLES = ("owner", "admin", "analyst", "approver", "viewer")


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"{name} is not set")
    return value


def _password() -> str:
    value = os.environ.get("ASOC_NEW_USER_PASSWORD") or getpass.getpass("Password for the new user: ")
    if len(value) < MIN_PASSWORD:
        sys.exit(f"the password needs at least {MIN_PASSWORD} characters")
    return value


def migrate(url: str) -> None:
    config = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    config.attributes["url"] = url
    command.upgrade(config, "head")


def set_role_passwords(url: str, passwords: dict[str, str]) -> None:
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            raw = connection.connection.driver_connection
            assert raw is not None  # noqa: S101
            for role, password in passwords.items():
                raw.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
    finally:
        engine.dispose()


def create_org(url: str, name: str, slug: str, email: str, password: str) -> None:
    org_id = uuid4()
    engine = create_engine(url)
    try:
        with Session(engine) as db, db.begin():
            set_tenant(db, org_id)
            db.add(Organisation(id=org_id, name=name, slug=slug))
            db.flush()
            chain.append(db, org_id, chain.SYSTEM, "organisation.created", "organisation", org_id, slug=slug)
            _add_member(db, org_id, email, "owner", password)
    finally:
        engine.dispose()


def add_member(url: str, slug: str, email: str, role: str, password: str) -> None:
    engine = create_engine(url)
    try:
        with Session(engine) as db, db.begin():
            org_id = db.scalar(select(Organisation.id).where(Organisation.slug == slug))
            if org_id is None:
                sys.exit("no such organisation (run this as the database owner)")
            set_tenant(db, org_id)
            _add_member(db, org_id, email, role, password)
    finally:
        engine.dispose()


def _add_member(db: Session, org_id: object, email: str, role: str, password: str) -> None:
    user = db.scalars(select(User).where(func.lower(User.email) == email.lower())).one_or_none()
    if user is None:
        user = User(email=email, display_name=email.split("@")[0], password_hash=hash_password(password))
        db.add(user)
        db.flush()
    else:
        print("This account exists already; its password was not changed.")
    member = Membership(org_id=org_id, user_id=user.id, role=role)
    db.add(member)
    db.flush()
    chain.append(db, member.org_id, chain.SYSTEM, "member.added", "user", user.id, role=role)


def main() -> None:
    parser = argparse.ArgumentParser(prog="app.cli", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate")
    commands.add_parser("set-role-passwords")
    org = commands.add_parser("create-org")
    org.add_argument("--name", required=True)
    org.add_argument("--slug", required=True)
    org.add_argument("--email", required=True)
    member = commands.add_parser("add-member")
    member.add_argument("--slug", required=True)
    member.add_argument("--email", required=True)
    member.add_argument("--role", required=True, choices=ROLES)
    args = parser.parse_args()

    url = _env("ASOC_MIGRATION_DATABASE_URL")
    if args.command == "migrate":
        migrate(url)
    elif args.command == "set-role-passwords":
        set_role_passwords(
            url,
            {
                "asoc_api": _env("ASOC_API_DB_PASSWORD"),
                "asoc_worker": _env("ASOC_WORKER_DB_PASSWORD"),
            },
        )
    elif args.command == "create-org":
        create_org(url, args.name, args.slug, args.email, _password())
    else:
        add_member(url, args.slug, args.email, args.role, _password())
    print("done")


if __name__ == "__main__":
    main()
