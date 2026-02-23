"""
Users collector: MFA status and password compliance per user.

MFA status (is_2sv_enrolled, is_2sv_enforced) is fetched from the
Directory API users.list() which provides real-time data. This avoids
the userUsageReport availability lag, which can cause all MFA fields
to appear as False when report data is not yet available for the
requested date.

Password compliance fields (password_strength, password_length_compliance)
and is_2sv_protected are still fetched from the Reports API userUsageReport
and merged in as supplementary data. If the usage report is unavailable
or returns blank values for a user, those fields default to empty/None
rather than overwriting the Directory API values with False.

Data freshness:
  - MFA enrolled/enforced: real-time (Directory API)
  - MFA protected: typically 2 days behind (userUsageReport)
  - Password compliance: typically 2 days behind (userUsageReport)
"""

import logging
from datetime import date, timedelta

from collectors.base import build_service, paginate
from config.settings import USAGE_REPORT_DATE_OFFSET_DAYS

logger = logging.getLogger(__name__)

_USAGE_PARAMETERS = ",".join([
    "accounts:is_2sv_protected",
    "accounts:password_strength",
    "accounts:password_length_compliance",
])


def _parse_param(params: list, name: str) -> str | None:
    """Return the value of a named parameter from a userUsageReport entry."""
    for p in params or []:
        if p.get("name") == name:
            vals = p.get("msgValue") or p.get("stringValues") or []
            if isinstance(vals, list) and vals:
                return vals[0].get("value") if isinstance(vals[0], dict) else vals[0]
            return p.get("stringValue") or p.get("boolValue") or p.get("intValue")
    return None


def _collect_directory_users() -> dict[str, dict]:
    """
    Fetch all users from the Directory API.

    Returns a dict keyed by primaryEmail with real-time MFA enrollment
    status and basic user metadata.
    """
    service = build_service("admin", "directory_v1")

    def request_factory(pageToken=None, **_):
        return service.users().list(
            customer="my_customer",
            maxResults=500,
            pageToken=pageToken,
            projection="full",
            orderBy="email",
        )

    users = {}
    for user in paginate(request_factory, result_key="users"):
        email = user.get("primaryEmail", "")
        if not email:
            continue
        users[email] = {
            "email": email,
            "is_admin": user.get("isAdmin", False),
            "is_delegated_admin": user.get("isDelegatedAdmin", False),
            "suspended": user.get("suspended", False),
            "mfa_enrolled": user.get("isEnrolledIn2Sv", False),
            "mfa_enforced": user.get("isEnforcedIn2Sv", False),
            "last_login": user.get("lastLoginTime", ""),
            "created_at": user.get("creationTime", ""),
        }

    logger.info("Directory API returned %d users", len(users))
    return users


def _collect_usage_supplement(report_date: str) -> dict[str, dict]:
    """
    Fetch password compliance and mfa_protected from userUsageReport.

    Returns a dict keyed by email. Only includes non-blank values so
    that missing report data does not overwrite Directory API values
    with False.
    """
    service = build_service("admin", "reports_v1")
    logger.info("Fetching userUsageReport supplement for date=%s", report_date)

    def request_factory(pageToken=None, **_):
        return service.userUsageReport().get(
            userKey="all",
            date=report_date,
            parameters=_USAGE_PARAMETERS,
            maxResults=1000,
            pageToken=pageToken,
        )

    supplement = {}
    try:
        for entry in paginate(request_factory, result_key="usageReports"):
            email = entry.get("entity", {}).get("userEmail", "")
            if not email:
                continue
            params = entry.get("parameters", [])

            protected_raw = _parse_param(params, "accounts:is_2sv_protected")
            strength_raw = _parse_param(params, "accounts:password_strength")
            length_raw = _parse_param(params, "accounts:password_length_compliance")

            row = {}
            # Only record non-null values so blank API responses don't
            # overwrite the Directory API MFA fields with False
            if protected_raw is not None:
                row["mfa_protected"] = protected_raw in ("true", True)
            if strength_raw:
                row["password_strength"] = strength_raw
            if length_raw is not None:
                row["password_length_ok"] = length_raw in ("true", True)

            if row:
                supplement[email] = row
    except Exception as exc:
        logger.warning(
            "userUsageReport supplement unavailable for %s: %s — "
            "password compliance and mfa_protected will be unknown",
            report_date, exc,
        )

    logger.info("userUsageReport supplement returned data for %d users", len(supplement))
    return supplement


def collect() -> tuple[list[dict], str]:
    """
    Fetch MFA status and password compliance for all users.

    Returns:
        (records, report_date) where records is a list of user dicts
        and report_date is the ISO date the usage report covers.
    """
    report_date = (date.today() - timedelta(days=USAGE_REPORT_DATE_OFFSET_DAYS)).isoformat()

    dir_users = _collect_directory_users()
    usage = _collect_usage_supplement(report_date)

    records = []
    for email, base in dir_users.items():
        sup = usage.get(email, {})
        record = {
            **base,
            "mfa_protected": sup.get("mfa_protected", False),
            "password_strength": sup.get("password_strength", ""),
            "password_length_ok": sup.get("password_length_ok"),  # None = unknown
            "report_date": report_date,
        }
        records.append(record)

    logger.info("Collected %d user records (report date: %s)", len(records), report_date)
    return records, report_date
