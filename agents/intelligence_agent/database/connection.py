"""Database engine, session factory, and schema initialization."""

from __future__ import annotations

import ssl
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from agents.intelligence_agent.database.models import Base


def _psycopg_available() -> bool:
    try:
        import psycopg  # noqa: F401
        from psycopg import pq  # noqa: F401

        return True
    except Exception:
        return False


def _prepare_pg8000_url(database_url: str) -> tuple[str, dict[str, object]]:
    """Convert a libpq-style Postgres URL for pure-Python pg8000 with TLS context."""
    parsed = urlparse(database_url)
    scheme = "postgresql+pg8000"
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    sslmode = params.pop("sslmode", "require").lower()
    params.pop("channel_binding", None)
    clean_query = urlencode(params)
    new_url = urlunparse(
        (scheme, parsed.netloc, parsed.path, parsed.params, clean_query, parsed.fragment)
    )
    connect_args: dict[str, object] = {}
    if sslmode != "disable":
        connect_args["ssl_context"] = ssl.create_default_context()
    return new_url, connect_args


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL (psycopg or pg8000)."""
    is_sqlite = database_url.startswith("sqlite")
    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {"future": True}
    target_url = database_url

    if is_sqlite:
        connect_args["check_same_thread"] = False
        if ":memory:" in database_url:
            engine_kwargs["poolclass"] = StaticPool
    else:
        # Neon / cloud Postgres closes idle SSL sockets when scaling to zero.
        engine_kwargs["pool_pre_ping"] = True
        engine_kwargs["pool_recycle"] = 300
        if target_url.startswith("postgresql+psycopg://") and not _psycopg_available():
            target_url, connect_args = _prepare_pg8000_url(target_url)

    engine = create_engine(target_url, connect_args=connect_args, **engine_kwargs)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _enable_sqlite_fk(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def get_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a configured SQLAlchemy sessionmaker."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _ensure_additive_columns(engine: Engine) -> None:
    """Safely add newly introduced optional columns to existing SQLite/PostgreSQL tables."""
    migrations: list[tuple[str, str, str]] = [
        ("threat_activity_forecasts", "predicted_lower_80", "FLOAT NOT NULL DEFAULT 0.0"),
        ("threat_activity_forecasts", "predicted_upper_80", "FLOAT NOT NULL DEFAULT 0.0"),
        ("threat_activity_forecasts", "deduped_count_7d", "INTEGER NOT NULL DEFAULT 0"),
        ("threat_activity_forecasts", "observed_baseline_days", "FLOAT NOT NULL DEFAULT 23.0"),
    ]
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    cols_by_table: dict[str, set[str]] = {}
    with engine.begin() as conn:
        for table_name, col_name, col_ddl in migrations:
            if table_name not in existing_tables:
                continue
            if table_name not in cols_by_table:
                cols_by_table[table_name] = {c["name"] for c in inspector.get_columns(table_name)}
            if col_name in cols_by_table[table_name]:
                continue
            conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
            cols_by_table[table_name].add(col_name)


def init_db(engine: Engine) -> None:
    """Create all tables if they do not exist and apply safe additive column migrations."""
    import agents.activity_forecasting_agent.database.models  # noqa: F401
    import agents.vuln_forecasting_agent.database.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_additive_columns(engine)
