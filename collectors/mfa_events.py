"""
MFA events collector.

Captures 2-step verification enrollment and disable events from the
Reports API. These events appear in two places:

  applicationName=login   → 2sv_enroll, 2sv_disable (user-initiated)
  applicationName=admin   → 2sv_enroll, 2sv_disable (admin-initiated, e.g. bulk enrollment)

Both are queried with broad time-range requests (no per-user filter)
to stay within the 250 filter-query/min quota cap.
"""

import hashlib
import logging
from datetime import datetime, timedelta, timezone

from collectors.base import build_service, paginate, extract_param
from config.settings import MFA_LOOKBACK_DAYS

logger = logging.getLogger(__name__)

_MFA_EVENT_NAMES = {"2sv_enroll", "2sv_disable"}

# Map Reports API event names to human-readable labels stored in DB
_EVENT_TYPE_MAP = {
    "2sv_enroll": "enrolled",
    "2sv_disable": "disabled",
}


def collect() -> list[dict]:
    """
    Fetch MFA enrollment and disable events for the configured lookback window.

    Returns a list of event dicts ready for storage.
    """
    service = build_service("admin", "reports_v1")

    start_time = (
        datetime.now(timezone.utc) - timedelta(days=MFA_LOOKBACK_DAYS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    logger.info(
        "Fetching MFA events since %s (last %d days)",
        start_time, MFA_LOOKBACK_DAYS,
    )

    all_events: list[dict] = []
    seen_ids: set[str] = set()

    for app_name in ("login", "admin"):
        logger.info("Querying MFA events from applicationName=%s", app_name)

        def request_factory(pageToken=None, _app=app_name, **_):
            return service.activities().list(
                userKey="all",
                applicationName=_app,
                startTime=start_time,
                maxResults=1000,
                pageToken=pageToken,
            )

        for item in paginate(request_factory, result_key="items"):
            actor_email = item.get("actor", {}).get("email", "")
            event_time = item.get("id", {}).get("time", "")
            unique_qualifier = item.get("id", {}).get("uniqueQualifier", "")

            for event in item.get("events", []):
                event_name = event.get("name", "")
                if event_name not in _MFA_EVENT_NAMES:
                    continue

                params = event.get("parameters", [])

                # The affected user may differ from the actor (when an admin acts on behalf of a user)
                affected_user = extract_param(params, "USER_EMAIL") or actor_email

                event_id = _make_event_id(unique_qualifier, event_name, affected_user)
                if event_id in seen_ids:
                    continue
                seen_ids.add(event_id)

                record = {
                    "event_id": event_id,
                    "user_email": affected_user,
                    "actor_email": actor_email,
                    "event_type": _EVENT_TYPE_MAP.get(event_name, event_name),
                    "timestamp": event_time,
                }
                all_events.append(record)

    logger.info("Collected %d MFA events", len(all_events))
    return all_events


def _make_event_id(unique_qualifier: str, event_name: str, email: str) -> str:
    raw = f"{unique_qualifier}:{event_name}:{email}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]
