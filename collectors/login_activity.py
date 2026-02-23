"""
Login activity collector.

Fetches login audit events from the Reports API using broad time-range
queries (no per-user filtering) to stay within the 250 filter-query/min quota.
Client-side filtering is applied after retrieval.

Events collected:
  - login          — successful and failed logins; carries login_type (auth method)
  - login_failure  — explicit failure events (also present in login with success=False)
  - login_challenge — when a 2FA challenge was presented; carries challenge method
  - logout         — explicit sign-out events

Key fields:
  login_type values: google_password, saml, exchange, 2sv_with_backup_code,
                     2sv_with_security_key, 2sv_with_totp, oidc, etc.
  login_challenge_method values: idv_preregistered_phone, idv_totp,
                                  idv_backup_code, idv_security_key, etc.
"""

import hashlib
import logging
from datetime import datetime, timedelta, timezone

from collectors.base import build_service, paginate, extract_param
from config.settings import LOGIN_LOOKBACK_DAYS

logger = logging.getLogger(__name__)

_EVENT_NAMES_TO_COLLECT = {"login", "login_failure", "login_challenge", "logout"}


def collect() -> list[dict]:
    """
    Fetch login events for the configured lookback window.

    Returns a list of event dicts ready for storage.
    """
    service = build_service("admin", "reports_v1")

    start_time = (
        datetime.now(timezone.utc) - timedelta(days=LOGIN_LOOKBACK_DAYS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    logger.info(
        "Fetching login activity events since %s (last %d days)",
        start_time, LOGIN_LOOKBACK_DAYS,
    )

    def request_factory(pageToken=None, **_):
        return service.activities().list(
            userKey="all",              # "all" does NOT count as a filter query
            applicationName="login",
            startTime=start_time,
            maxResults=1000,
            pageToken=pageToken,
        )

    events = []
    for item in paginate(request_factory, result_key="items"):
        actor_email = item.get("actor", {}).get("email", "")
        event_time = item.get("id", {}).get("time", "")
        unique_qualifier = item.get("id", {}).get("uniqueQualifier", "")
        ip_address = item.get("ipAddress", "")

        for event in item.get("events", []):
            event_name = event.get("name", "")
            if event_name not in _EVENT_NAMES_TO_COLLECT:
                continue

            params = event.get("parameters", [])

            login_success_raw = extract_param(params, "login_success", "boolValue")
            is_suspicious_raw = extract_param(params, "is_suspicious", "boolValue")

            record = {
                "event_id": _make_event_id(unique_qualifier, event_name, actor_email),
                "user_email": actor_email,
                "timestamp": event_time,
                "event_name": event_name,
                "login_type": extract_param(params, "login_type"),
                "login_success": (
                    1 if login_success_raw is True
                    else 0 if login_success_raw is False
                    else None
                ),
                "is_suspicious": 1 if is_suspicious_raw else 0,
                "challenge_method": extract_param(params, "login_challenge_method"),
                "ip_address": ip_address,
            }
            events.append(record)

    logger.info("Collected %d login activity events", len(events))
    return events


def _make_event_id(unique_qualifier: str, event_name: str, email: str) -> str:
    """
    Build a stable unique ID for each event record.

    The Reports API uniqueQualifier identifies the outer activity item,
    but a single item can contain multiple events. We hash all three
    components to get a per-event ID.
    """
    raw = f"{unique_qualifier}:{event_name}:{email}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]
