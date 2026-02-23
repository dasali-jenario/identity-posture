"""
User account events collector.

Captures password changes and recovery information changes from the
Reports API user_accounts application. These events are security-relevant
because they may indicate account takeover or persistence attempts.

Events collected:
  password_edit        → user or admin changed the account password
  recovery_email_edit  → recovery email address was changed
  recovery_phone_edit  → recovery phone number was changed

applicationName=user_accounts is queried with a broad time-range request
(no per-user filter) to stay within the 250 filter-query/min quota cap.

Note: 2sv_disable events are collected separately in collectors/mfa_events.py
and are NOT duplicated here.
"""

import hashlib
import logging
from datetime import datetime, timedelta, timezone

from collectors.base import build_service, paginate, extract_param
from config.settings import USER_ACCOUNT_LOOKBACK_DAYS

logger = logging.getLogger(__name__)

_EVENT_NAMES = {"password_edit", "recovery_email_edit", "recovery_phone_edit"}

_EVENT_TYPE_MAP = {
    "password_edit": "password_change",
    "recovery_email_edit": "recovery_email_edit",
    "recovery_phone_edit": "recovery_phone_edit",
}


def collect() -> list[dict]:
    """
    Fetch password change and recovery info change events.

    Returns a list of event dicts ready for storage.
    """
    service = build_service("admin", "reports_v1")

    start_time = (
        datetime.now(timezone.utc) - timedelta(days=USER_ACCOUNT_LOOKBACK_DAYS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    logger.info(
        "Fetching user account events since %s (last %d days)",
        start_time, USER_ACCOUNT_LOOKBACK_DAYS,
    )

    def request_factory(pageToken=None, **_):
        return service.activities().list(
            userKey="all",
            applicationName="user_accounts",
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
            if event_name not in _EVENT_NAMES:
                continue

            params = event.get("parameters", [])

            # Affected user may differ from actor when an admin acts on behalf of a user
            affected_user = extract_param(params, "USER_EMAIL") or actor_email

            event_id = _make_event_id(unique_qualifier, event_name, affected_user)
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)

            events.append({
                "event_id": event_id,
                "user_email": affected_user,
                "actor_email": actor_email,
                "event_type": _EVENT_TYPE_MAP.get(event_name, event_name),
                "timestamp": event_time,
            })

    logger.info("Collected %d user account events", len(events))
    return events


def _make_event_id(unique_qualifier: str, event_name: str, email: str) -> str:
    raw = f"{unique_qualifier}:{event_name}:{email}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]
