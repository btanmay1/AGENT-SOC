"""Migrations run as the database owner, using ASOC_MIGRATION_DATABASE_URL."""

import os

from alembic import context
from app.models import Base
from sqlalchemy import create_engine

url = context.config.attributes.get("url") or os.environ["ASOC_MIGRATION_DATABASE_URL"]
engine = create_engine(url)
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
engine.dispose()
