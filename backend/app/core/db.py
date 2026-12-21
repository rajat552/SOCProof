from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from .config import settings

connect_args = {}
if settings.database_url.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    pass


def ensure_schema_columns() -> None:
    """Safely add new columns to existing tables without dropping user data."""
    migrations = {
        "analyses": [
            ("language", "VARCHAR(16) DEFAULT 'en'"),
            ("data_classification", "VARCHAR(32) DEFAULT 'demo'"),
        ],
        "model_runs": [
            ("model_revision", "VARCHAR(128)"),
            ("prompt_sha256", "VARCHAR(64)"),
            ("input_sha256", "VARCHAR(64)"),
            ("output_sha256", "VARCHAR(64)"),
            ("is_simulated", "BOOLEAN DEFAULT 1"),
            ("provider_request_id", "VARCHAR(128)"),
            ("input_tokens", "INTEGER"),
            ("output_tokens", "INTEGER"),
            ("error_code", "VARCHAR(64)"),
        ],
        "benchmark_suites": [
            ("provenance_class", "VARCHAR(32) DEFAULT 'mixed'"),
            ("dataset_source", "VARCHAR(255)"),
            ("license", "VARCHAR(100)"),
            ("suite_sha256", "VARCHAR(64)"),
        ],
        "benchmark_cases": [
            ("case_kind", "VARCHAR(64) DEFAULT 'natural'"),
            ("injected_report", "JSON"),
        ],
        "benchmark_runs": [
            ("prompt_sha256", "VARCHAR(64)"),
            ("verifier_version", "VARCHAR(32) DEFAULT 'verifier-v1'"),
            ("attack_snapshot_version", "VARCHAR(64)"),
            ("suite_sha256", "VARCHAR(64)"),
        ],
    }
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in migrations.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
