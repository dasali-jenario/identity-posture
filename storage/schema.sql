-- Identity Security Posture — SQLite schema
-- All event tables use INSERT OR IGNORE on event_id to prevent duplicates
-- across repeated collection runs.

-- Users: MFA status and password compliance snapshot (one row per run date per user)
CREATE TABLE IF NOT EXISTS users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    email                   TEXT NOT NULL,
    is_admin                INTEGER NOT NULL DEFAULT 0,
    is_delegated_admin      INTEGER NOT NULL DEFAULT 0,
    suspended               INTEGER NOT NULL DEFAULT 0,
    mfa_enrolled            INTEGER NOT NULL DEFAULT 0,
    mfa_enforced            INTEGER NOT NULL DEFAULT 0,
    mfa_protected           INTEGER NOT NULL DEFAULT 0,
    password_strength       TEXT,           -- "STRONG", "WEAK", or blank for hash-synced users
    password_length_ok      INTEGER,        -- 1 = meets policy, 0 = does not, NULL = unknown
    last_login              TEXT,
    created_at              TEXT,
    report_date             TEXT NOT NULL,  -- the date the usage report covers (YYYY-MM-DD)
    collected_at            TEXT NOT NULL,
    UNIQUE(email, report_date)
);

-- Password policy: org-level settings (one row per collection run)
CREATE TABLE IF NOT EXISTS password_policy (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    min_length                  INTEGER,
    max_length                  INTEGER,
    is_strong_password_required INTEGER,
    allow_reuse                 INTEGER,
    expiry_days                 INTEGER,
    collected_at                TEXT NOT NULL
);

-- Login events: raw login audit events from the Reports API
CREATE TABLE IF NOT EXISTS login_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT UNIQUE NOT NULL,
    user_email      TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    event_name      TEXT,           -- "login", "login_failure", "login_challenge", "logout"
    login_type      TEXT,           -- "google_password", "saml", "2sv_with_security_key", etc.
    login_success   INTEGER,        -- 1 = success, 0 = failure, NULL = not applicable
    is_suspicious   INTEGER NOT NULL DEFAULT 0,
    challenge_method TEXT,          -- populated for login_challenge events
    ip_address      TEXT,
    collected_at    TEXT NOT NULL
);

-- MFA events: 2sv_enroll and 2sv_disable audit events
CREATE TABLE IF NOT EXISTS mfa_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT UNIQUE NOT NULL,
    user_email      TEXT NOT NULL,
    actor_email     TEXT,           -- who made the change (could be admin or the user themselves)
    event_type      TEXT NOT NULL,  -- "enrolled" or "disabled"
    timestamp       TEXT NOT NULL,
    collected_at    TEXT NOT NULL
);

-- OAuth tokens: current grants per user (snapshot refreshed each run)
CREATE TABLE IF NOT EXISTS oauth_tokens (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id        TEXT UNIQUE NOT NULL,   -- hash(client_id + user_email)
    user_email      TEXT NOT NULL,
    app_name        TEXT,
    client_id       TEXT NOT NULL,
    is_anonymous    INTEGER NOT NULL DEFAULT 0,
    is_native_app   INTEGER NOT NULL DEFAULT 0,
    scopes          TEXT,                   -- JSON array stored as string
    scope_risk_level TEXT,                  -- "HIGH", "MEDIUM", or "LOW"
    status          TEXT DEFAULT 'active',  -- "active" or "revoked"
    first_seen      TEXT,
    last_seen       TEXT,
    collected_at    TEXT NOT NULL
);

-- OAuth events: grant and revoke history from the Reports API token application
CREATE TABLE IF NOT EXISTS oauth_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT UNIQUE NOT NULL,
    user_email      TEXT NOT NULL,
    app_name        TEXT,
    client_id       TEXT,
    event_type      TEXT NOT NULL,  -- "authorized" or "revoked"
    scopes          TEXT,           -- JSON array stored as string
    timestamp       TEXT NOT NULL,
    collected_at    TEXT NOT NULL
);

-- User account events: password changes and recovery info changes (applicationName=user_accounts)
CREATE TABLE IF NOT EXISTS user_account_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT UNIQUE NOT NULL,
    user_email      TEXT NOT NULL,
    actor_email     TEXT,           -- who made the change (may differ from user_email for admin actions)
    event_type      TEXT NOT NULL,  -- "password_change", "recovery_email_edit", "recovery_phone_edit"
    timestamp       TEXT NOT NULL,
    collected_at    TEXT NOT NULL
);

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS idx_users_email        ON users(email, report_date);
CREATE INDEX IF NOT EXISTS idx_login_user_time    ON login_events(user_email, timestamp);
CREATE INDEX IF NOT EXISTS idx_mfa_user_time      ON mfa_events(user_email, timestamp);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user  ON oauth_tokens(user_email, status);
CREATE INDEX IF NOT EXISTS idx_oauth_events_user  ON oauth_events(user_email, timestamp);
CREATE INDEX IF NOT EXISTS idx_ua_events_user_time ON user_account_events(user_email, timestamp);
