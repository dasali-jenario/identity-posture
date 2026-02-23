"""
Dashboard renderer.

Pulls the latest data from SQLite and renders a self-contained HTML
file using Jinja2. No web server required — open the output file in
any browser.

Output files:
  reports/dashboard_<timestamp>.html  — timestamped archive copy
  reports/dashboard_latest.html       — always points to the most recent run
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from config.settings import REPORT_DIR, LOGIN_LOOKBACK_DAYS, MFA_LOOKBACK_DAYS, OAUTH_LOOKBACK_DAYS, USER_ACCOUNT_LOOKBACK_DAYS
from storage.db import (
    get_latest_users,
    get_latest_password_policy,
    get_login_events,
    get_mfa_events,
    get_oauth_tokens,
    get_oauth_events,
    get_user_account_events,
)

logger = logging.getLogger(__name__)

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_dashboard() -> str:
    """
    Generate the HTML dashboard from current DB contents.

    Returns the absolute path to the generated file.
    """
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=True,
    )

    users = get_latest_users()
    password_policy = get_latest_password_policy()
    login_events = get_login_events(days=LOGIN_LOOKBACK_DAYS)
    mfa_events = get_mfa_events(days=MFA_LOOKBACK_DAYS)
    oauth_tokens = get_oauth_tokens(status="active")
    oauth_events = get_oauth_events(days=OAUTH_LOOKBACK_DAYS)
    user_account_events = get_user_account_events(days=USER_ACCOUNT_LOOKBACK_DAYS)

    total = len(users)
    mfa_enrolled_count = sum(1 for u in users if u["mfa_enrolled"])
    mfa_protected_count = sum(1 for u in users if u["mfa_protected"])
    admins_no_mfa = [u for u in users if u["is_admin"] and not u["mfa_enrolled"]]
    suspended_count = sum(1 for u in users if u["suspended"])
    suspicious_logins = [e for e in login_events if e["is_suspicious"]]
    high_risk_tokens = [t for t in oauth_tokens if t["scope_risk_level"] == "HIGH"]
    pw_noncompliant = [
        u for u in users
        if u["password_length_ok"] is not None and not u["password_length_ok"]
    ]
    pw_change_count = sum(1 for e in user_account_events if e["event_type"] == "password_change")
    recovery_change_count = sum(1 for e in user_account_events if e["event_type"] in ("recovery_email_edit", "recovery_phone_edit"))
    mfa_disabled_count = sum(1 for e in mfa_events if e["event_type"] == "disabled")

    report_date = users[0]["report_date"] if users else "N/A"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    summary = {
        "total_users": total,
        "suspended_count": suspended_count,
        "mfa_enrolled_count": mfa_enrolled_count,
        "mfa_enrolled_pct": _pct(mfa_enrolled_count, total),
        "mfa_protected_count": mfa_protected_count,
        "mfa_protected_pct": _pct(mfa_protected_count, total),
        "admins_no_mfa_count": len(admins_no_mfa),
        "suspicious_login_count": len(suspicious_logins),
        "high_risk_token_count": len(high_risk_tokens),
        "pw_noncompliant_count": len(pw_noncompliant),
        "pw_change_count": pw_change_count,
        "recovery_change_count": recovery_change_count,
        "mfa_disabled_count": mfa_disabled_count,
        "report_date": report_date,
        "generated_at": generated_at,
        "login_lookback_days": LOGIN_LOOKBACK_DAYS,
        "mfa_lookback_days": MFA_LOOKBACK_DAYS,
        "oauth_lookback_days": OAUTH_LOOKBACK_DAYS,
        "user_account_lookback_days": USER_ACCOUNT_LOOKBACK_DAYS,
    }

    template = env.get_template("index.html")
    html = template.render(
        summary=summary,
        users=users,
        password_policy=password_policy,
        login_events=login_events,
        mfa_events=mfa_events,
        oauth_tokens=oauth_tokens,
        oauth_events=oauth_events,
        admins_no_mfa=admins_no_mfa,
        user_account_events=user_account_events,
    )

    os.makedirs(REPORT_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_path = os.path.join(REPORT_DIR, f"dashboard_{timestamp}.html")
    latest_path = os.path.join(REPORT_DIR, "dashboard_latest.html")

    with open(archive_path, "w", encoding="utf-8") as f:
        f.write(html)
    with open(latest_path, "w", encoding="utf-8") as f:
        f.write(html)

    logger.info("Dashboard written to %s", latest_path)
    return os.path.abspath(latest_path)


def _pct(count: int, total: int) -> int:
    if total == 0:
        return 0
    return round(100 * count / total)
