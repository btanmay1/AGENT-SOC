"""Database access and tenant context. Every tenant query runs inside `tenant_tx`."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from uuid import UUID

from psycopg.errors import DeadlockDetected, SerializationFailure
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker


class Database:
    def __init__(self, url: str) -> None:
        # hide_parameters keeps submitted values out of exception messages.
        self.engine: Engine = create_engine(
            url, pool_pre_ping=True, pool_size=10, max_overflow=10, hide_parameters=True
        )
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    @contextmanager
    def tx(self) -> Iterator[Session]:
        """A transaction with no tenant. Row-level security hides all tenant rows."""
        with self._sessions.begin() as session:
            yield session

    @contextmanager
    def tenant_tx(self, org_id: UUID) -> Iterator[Session]:
        with self.tx() as session:
            set_tenant(session, org_id)
            yield session

    def retrying[T](self, work: Callable[[], T], attempts: int = 3) -> T:
        """Run a whole transaction again if PostgreSQL aborted it because of concurrency."""
        for remaining in reversed(range(attempts)):
            try:
                return work()
            except OperationalError as error:
                if remaining == 0 or not isinstance(error.orig, DeadlockDetected | SerializationFailure):
                    raise
        raise AssertionError("unreachable")

    def dispose(self) -> None:
        self.engine.dispose()


def set_tenant(session: Session, org_id: UUID) -> None:
    # Third argument true: the setting ends with the transaction, so pooling cannot leak it.
    session.execute(text("SELECT set_config('app.org_id', :org, true)"), {"org": str(org_id)})
