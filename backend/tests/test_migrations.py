import psycopg
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from app import cli
from app.models import Base
from sqlalchemy import create_engine

from .conftest import sqlalchemy_url


def objects(url):
    with psycopg.connect(url) as c:
        return c.execute(
            "SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'alembic_version'),"
            " (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace)"
        ).fetchone()


def test_up_down_up_on_an_empty_database(make_database):
    url = make_database()
    cli.migrate(sqlalchemy_url(url))
    before = objects(url)
    config = Config("backend/alembic.ini")
    config.attributes["url"] = sqlalchemy_url(url)
    command.downgrade(config, "base")
    assert objects(url) == (0, 0)
    command.upgrade(config, "head")
    assert objects(url) == before == (14, 7)


def test_models_match_migrations(database):
    engine = create_engine(sqlalchemy_url(database.owner))
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []
    engine.dispose()


def test_every_tenant_table_forces_row_level_security(admin):
    rows = admin.execute(
        "SELECT relname FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace"
        " AND NOT (relrowsecurity AND relforcerowsecurity) ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in rows] == ["alembic_version", "user_sessions", "users"]


@pytest.mark.parametrize("role", ["asoc_api", "asoc_worker"])
def test_service_roles_have_no_special_powers(admin, role):
    row = admin.execute(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb,"
        " (SELECT count(*) FROM pg_class c WHERE c.relowner = r.oid) FROM pg_roles r WHERE rolname = %s",
        (role,),
    ).fetchone()
    assert row == (False, False, False, False, 0)
