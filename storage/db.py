"""
SQLite storage layer.

Provides init_db(), upsert helpers for each data type, and query
functions used by the dashboard renderer.
"""

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from config.settings import DB_PATH

logger = logging.getLogger(__name__)


@contextmanager
def _conn():
    """Open a WAL-mode SQLite connection, commit on exit, rollback on error."""
    os.makedirs(os.path.dirname(DB_PATH) if os.path.dirname(DB_PATH) else ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create all tables if they don't exist."""
    schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
    with open(schema_path) as f:
        schema = f.read()
    with _conn() as conn:
        conn.executescript(schema)
    logger.info("Database initialised at %s", DB_PATH)


# ---------------------------------------------------------------------------
# Upsert helpers
# ---------------------------------------------------------------------------

def upsert_users(records: list[dict], collected_at: str = None):
    if not records:
        return
    now = collected_at or _now()
    rows = [{**r, "collected_at": now} for r in records]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO users
              (email, is_admin, is_delegated_admin, suspended,
               mfa_enrolled, mfa_enforced, mfa_protected,
               password_strength, password_length_ok,
               last_login, created_at, report_date, collected_at)
            VALUES
              (:email, :is_admin, :is_delegated_admin, :suspended,
               :mfa_enrolled, :mfa_enforced, :mfa_protected,
               :password_strength, :password_length_ok,
               :last_login, :created_at, :report_date, :collected_at)
            """,
            rows,
        )
    logger.info("Upserted %d user records", len(rows))


def insert_password_policy(policy: dict):
    if not policy:
        return
    now = policy.get("collected_at") or _now()
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO password_policy
              (min_length, max_length, is_strong_password_required,
               allow_reuse, expiry_days, collected_at)
            VALUES
              (:min_length, :max_length, :is_strong_password_required,
               :allow_reuse, :expiry_days, :collected_at)
            """,
            {**policy, "collected_at": now},
        )


def upsert_login_events(events: list[dict], collected_at: str = None):
    if not events:
        return
    now = collected_at or _now()
    rows = [{**e, "collected_at": now} for e in events]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO login_events
              (event_id, user_email, timestamp, event_name,
               login_type, login_success, is_suspicious,
               challenge_method, ip_address, collected_at)
            VALUES
              (:event_id, :user_email, :timestamp, :event_name,
               :login_type, :login_success, :is_suspicious,
               :challenge_method, :ip_address, :collected_at)
            """,
            rows,
        )
    logger.info("Inserted %d login event records (duplicates ignored)", len(rows))


def upsert_mfa_events(events: list[dict], collected_at: str = None):
    if not events:
        return
    now = collected_at or _now()
    rows = [{**e, "collected_at": now} for e in events]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO mfa_events
              (event_id, user_email, actor_email, event_type, timestamp, collected_at)
            VALUES
              (:event_id, :user_email, :actor_email, :event_type, :timestamp, :collected_at)
            """,
            rows,
        )
    logger.info("Inserted %d MFA event records (duplicates ignored)", len(rows))


def upsert_oauth_tokens(tokens: list[dict], collected_at: str = None):
    if not tokens:
        return
    now = collected_at or _now()
    rows = [{**t, "collected_at": now} for t in tokens]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO oauth_tokens
              (token_id, user_email, app_name, client_id,
               is_anonymous, is_native_app, scopes, scope_risk_level,
               status, first_seen, last_seen, collected_at)
            VALUES
              (:token_id, :user_email, :app_name, :client_id,
               :is_anonymous, :is_native_app, :scopes, :scope_risk_level,
               :status, :first_seen, :last_seen, :collected_at)
            """,
            rows,
        )
    logger.info("Upserted %d OAuth token records", len(rows))


def upsert_user_account_events(events: list[dict], collected_at: str = None):
    if not events:
        return
    now = collected_at or _now()
    rows = [{**e, "collected_at": now} for e in events]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO user_account_events
              (event_id, user_email, actor_email, event_type, timestamp, collected_at)
            VALUES
              (:event_id, :user_email, :actor_email, :event_type, :timestamp, :collected_at)
            """,
            rows,
        )
    logger.info("Inserted %d user account event records (duplicates ignored)", len(rows))


def upsert_oauth_events(events: list[dict], collected_at: str = None):
    if not events:
        return
    now = collected_at or _now()
    rows = [{**e, "collected_at": now} for e in events]
    with _conn() as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO oauth_events
              (event_id, user_email, app_name, client_id,
               event_type, scopes, timestamp, collected_at)
            VALUES
              (:event_id, :user_email, :app_name, :client_id,
               :event_type, :scopes, :timestamp, :collected_at)
            """,
            rows,
        )
    logger.info("Inserted %d OAuth event records (duplicates ignored)", len(rows))


# ---------------------------------------------------------------------------
# Query helpers (used by the renderer)
# ---------------------------------------------------------------------------

def get_latest_users() -> list[dict]:
    """Return the most recent user snapshot (latest report_date)."""
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM users
            WHERE report_date = (SELECT MAX(report_date) FROM users)
            ORDER BY is_admin DESC, email
            """
        ).fetchall()
    return [dict(r) for r in rows]


def get_latest_password_policy() -> dict | None:
    """Return the most recently collected password policy row."""
    with _conn() as conn:
        row = conn.execute(
            "SELECT * FROM password_policy ORDER BY collected_at DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def get_login_events(days: int = 7) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM login_events
            WHERE timestamp >= datetime('now', :offset)
            ORDER BY timestamp DESC
            """,
            {"offset": f"-{days} days"},
        ).fetchall()
    return [dict(r) for r in rows]


def get_mfa_events(days: int = 30) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM mfa_events
            WHERE timestamp >= datetime('now', :offset)
            ORDER BY timestamp DESC
            """,
            {"offset": f"-{days} days"},
        ).fetchall()
    return [dict(r) for r in rows]


def get_user_account_events(days: int = 30) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM user_account_events
            WHERE timestamp >= datetime('now', :offset)
            ORDER BY timestamp DESC
            """,
            {"offset": f"-{days} days"},
        ).fetchall()
    return [dict(r) for r in rows]


def get_oauth_tokens(status: str = "active") -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM oauth_tokens
            WHERE status = :status
            ORDER BY scope_risk_level DESC, user_email, app_name
            """,
            {"status": status},
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["scopes"] = json.loads(d["scopes"] or "[]")
        except (json.JSONDecodeError, TypeError):
            d["scopes"] = []
        result.append(d)
    return result


def get_oauth_events(days: int = 30) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM oauth_events
            WHERE timestamp >= datetime('now', :offset)
            ORDER BY timestamp DESC
            """,
            {"offset": f"-{days} days"},
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["scopes"] = json.loads(d["scopes"] or "[]")
        except (json.JSONDecodeError, TypeError):
            d["scopes"] = []
        result.append(d)
    return result


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
