from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from config.settings import settings
from .models import Base

engine = create_engine(settings.DB_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)


def _ensure_schema_columns():
    """Safely add newly introduced columns to existing SQLite/SQL databases."""
    inspector = inspect(engine)
    if not inspector.has_table("runtime_events"):
        return

    existing = {col["name"] for col in inspector.get_columns("runtime_events")}
    migrations = [
        ("is_flagged", "BOOLEAN DEFAULT 0"),
        ("is_blocked", "BOOLEAN DEFAULT 0"),
        ("block_reason", "VARCHAR DEFAULT ''"),
    ]
    with engine.begin() as conn:
        for column_name, column_def in migrations:
            if column_name not in existing:
                conn.execute(text(f"ALTER TABLE runtime_events ADD COLUMN {column_name} {column_def}"))


_ensure_schema_columns()
