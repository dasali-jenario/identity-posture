"""
OAuth tokens collector.

Two data sources are combined:

1. Directory API tokens.list (per-user) — current grant state
   One API call per user. Fetched in parallel via a thread pool
   capped at OAUTH_FETCH_WORKERS to stay within quota limits.

2. Reports API applicationName=token — historical grant/revoke events
   Queried with a broad time range (no per-user filter) to avoid the
   250 filter-query/min quota cap.

Scope risk classification:
  HIGH   — write access to Gmail, full Drive, or any admin directory scope
  MEDIUM — read access to Gmail, Calendar, Contacts, Docs, Sheets
  LOW    — everything else (profile, openid, etc.)
"""

import hashlib
import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

from collectors.base import build_service, paginate, extract_param
from config.settings import (
    HIGH_RISK_SCOPE_PATTERNS,
    MEDIUM_RISK_SCOPE_PATTERNS,
    OAUTH_FETCH_WORKERS,
    OAUTH_LOOKBACK_DAYS,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Scope risk classification
# ---------------------------------------------------------------------------

def classify_scope_risk(scopes: list[str]) -> str:
    scope_str = " ".join(scopes).lower()
    for pattern in HIGH_RISK_SCOPE_PATTERNS:
        if pattern.lower() in scope_str:
            return "HIGH"
    for pattern in MEDIUM_RISK_SCOPE_PATTERNS:
        if pattern.lower() in scope_str:
            return "MEDIUM"
    return "LOW"


# ---------------------------------------------------------------------------
# Current token state (tokens.list per user)
# ---------------------------------------------------------------------------

def _fetch_tokens_for_user(args: tuple) -> list[dict]:
    """Fetch current OAuth grants for a single user. Designed for thread pool use.

    Builds its own service instance rather than sharing one across threads —
    googleapiclient HTTP connections are not thread-safe.
    """
    email, now = args
    try:
        service = build_service("admin", "directory_v1")
        response = service.tokens().list(userKey=email).execute()
    except Exception as exc:
        logger.warning("tokens.list failed for %s: %s", email, exc)
        return []

    tokens = []
    for token in response.get("items", []):
        client_id = token.get("clientId", "")
        scopes = token.get("scopes", [])
        token_id = hashlib.sha256(f"{client_id}:{email}".encode()).hexdigest()[:40]

        tokens.append({
            "token_id": token_id,
            "user_email": email,
            "app_name": token.get("displayText", ""),
            "client_id": client_id,
            "is_anonymous": 1 if token.get("anonymous") else 0,
            "is_native_app": 1 if token.get("nativeApp") else 0,
            "scopes": json.dumps(scopes),
            "scope_risk_level": classify_scope_risk(scopes),
            "status": "active",
            "first_seen": now,
            "last_seen": now,
        })
    return tokens


def collect_current_tokens(user_emails: list[str]) -> list[dict]:
    """
    Collect current OAuth grants for all users via tokens.list.

    Uses a thread pool to parallelise per-user API calls while capping
    concurrency to stay within quota limits.
    """
    if not user_emails:
        return []

    now = datetime.now(timezone.utc).isoformat()

    logger.info(
        "Fetching OAuth tokens for %d users (%d workers)",
        len(user_emails), OAUTH_FETCH_WORKERS,
    )

    args_list = [(email, now) for email in user_emails]
    all_tokens: list[dict] = []

    with ThreadPoolExecutor(max_workers=OAUTH_FETCH_WORKERS) as pool:
        futures = {pool.submit(_fetch_tokens_for_user, args): args[1] for args in args_list}
        for future in as_completed(futures):
            email = futures[future]
            try:
                tokens = future.result()
                all_tokens.extend(tokens)
            except Exception as exc:
                logger.warning("Unexpected error fetching tokens for %s: %s", email, exc)

    logger.info("Collected %d active OAuth token grants", len(all_tokens))
    return all_tokens


# ---------------------------------------------------------------------------
# Historical grant/revoke events (Reports API token activity)
# ---------------------------------------------------------------------------

_EVENT_TYPE_MAP = {
    "authorize": "authorized",
    "revoke": "revoked",
}

_TOKEN_EVENT_NAMES = set(_EVENT_TYPE_MAP.keys())


def collect_token_events() -> list[dict]:
    """
    Collect OAuth grant and revoke events from the Reports API token application.

    Uses a broad time-range query (no per-user filter) to avoid quota caps.
    """
    service = build_service("admin", "reports_v1")

    start_time = (
        datetime.now(timezone.utc) - timedelta(days=OAUTH_LOOKBACK_DAYS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    logger.info(
        "Fetching OAuth token events since %s (last %d days)",
        start_time, OAUTH_LOOKBACK_DAYS,
    )

    def request_factory(pageToken=None, **_):
        return service.activities().list(
            userKey="all",
            applicationName="token",
            startTime=start_time,
            maxResults=1000,
            pageToken=pageToken,
        )

    events: list[dict] = []
    seen_ids: set[str] = set()

    for item in paginate(request_factory, result_key="items"):
        actor_email = item.get("actor", {}).get("email", "")
        event_time = item.get("id", {}).get("time", "")
        unique_qualifier = item.get("id", {}).get("uniqueQualifier", "")

        for event in item.get("events", []):
            event_name = event.get("name", "")
            if event_name not in _TOKEN_EVENT_NAMES:
                continue

            params = event.get("parameters", [])
            client_id = extract_param(params, "client_id") or ""
            app_name = extract_param(params, "app_name") or ""
            scopes_raw = extract_param(params, "scope") or ""
            scopes = [s.strip() for s in scopes_raw.split() if s.strip()]

            event_id = _make_event_id(unique_qualifier, event_name, actor_email, client_id)
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)

            events.append({
                "event_id": event_id,
                "user_email": actor_email,
                "app_name": app_name,
                "client_id": client_id,
                "event_type": _EVENT_TYPE_MAP.get(event_name, event_name),
                "scopes": json.dumps(scopes),
                "timestamp": event_time,
            })

    logger.info("Collected %d OAuth token events", len(events))
    return events


def _make_event_id(unique_qualifier: str, event_name: str, email: str, client_id: str) -> str:
    raw = f"{unique_qualifier}:{event_name}:{email}:{client_id}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]
