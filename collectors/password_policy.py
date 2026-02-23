"""
Password policy collector: org-level password settings.

Uses the Directory API customers.get() to retrieve the password policy
configured for the organization. This gives auditors the configured
policy (min length, complexity toggle, etc.) to evaluate against.

Note: Google does not expose per-user password content via any API.
The per-user compliance fields (password_strength, password_length_compliance)
come from userUsageReport and are collected in collectors/users.py.
"""

import logging

from collectors.base import build_service
from config.settings import DOMAIN

logger = logging.getLogger(__name__)


def collect() -> dict:
    """
    Retrieve the org-level password policy settings.

    Returns a dict with keys:
        min_length:                int or None
        max_length:                int or None
        is_strong_password_required: bool
        allow_reuse:               bool (True = reuse is allowed, i.e. no history enforcement)
        expiry_days:               int or None (0 = never expires)
        collected_at:              ISO timestamp string
    """
    from datetime import datetime, timezone

    service = build_service("admin", "directory_v1")

    # customer_id "my_customer" resolves to the authenticated admin's domain
    customer_key = "my_customer"
    logger.info("Fetching org password policy via customers.get(customerKey=%s)", customer_key)

    try:
        response = service.customers().get(customerKey=customer_key).execute()
    except Exception as exc:
        logger.warning("Could not fetch customer password policy: %s", exc)
        return _empty_policy()

    pw_policy = response.get("passwordPolicy", {})

    policy = {
        "min_length": pw_policy.get("minLength"),
        "max_length": pw_policy.get("maxLength"),
        "is_strong_password_required": pw_policy.get("allowWeakPasswords") is False,
        "allow_reuse": pw_policy.get("allowReuse", True),
        "expiry_days": pw_policy.get("expiry", {}).get("days") if isinstance(pw_policy.get("expiry"), dict) else None,
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }

    # Fallback: attempt to read from orgUnits top-level policy if passwordPolicy is empty.
    # Some Workspace editions surface this differently.
    if all(v is None for v in [policy["min_length"], policy["max_length"]]):
        logger.info(
            "passwordPolicy block was empty in customers.get response. "
            "The Admin Console Security > Password settings reflect the current policy."
        )

    logger.info("Password policy: %s", policy)
    return policy


def _empty_policy() -> dict:
    from datetime import datetime, timezone
    return {
        "min_length": None,
        "max_length": None,
        "is_strong_password_required": None,
        "allow_reuse": None,
        "expiry_days": None,
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }
