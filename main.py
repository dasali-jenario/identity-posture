#!/usr/bin/env python3
"""
Google Workspace Identity Security Posture Dashboard
CLI entry point.

Usage:
  python main.py run              # collect all data + generate HTML report
  python main.py run --open       # collect + open in browser
  python main.py collect          # only collect and store to SQLite
  python main.py report           # only regenerate HTML from stored data
  python main.py run --collectors users,policy,logins,mfa,oauth

Collectors:
  users          — MFA status + password compliance (userUsageReport, bulk)
  policy         — Org-level password policy settings
  logins         — Login activity and auth methods
  mfa            — MFA enroll/disable events
  oauth          — Third-party OAuth token grants and events
  user_accounts  — Password change and recovery info change events

See README.md for full GCP and Admin Console setup instructions.
"""

import argparse
import logging
import os
import sys
import webbrowser
from datetime import datetime, timezone


def _setup_logging(level: str):
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _check_env():
    """Warn early if required env vars are missing."""
    missing = []
    for var in ("GOOGLE_DELEGATED_ADMIN", "GOOGLE_DOMAIN"):
        if not os.getenv(var):
            missing.append(var)
    if missing:
        print(
            f"ERROR: Missing required environment variables: {', '.join(missing)}\n"
            "Copy .env.example to .env and fill in your values.",
            file=sys.stderr,
        )
        sys.exit(1)


def cmd_collect(args):
    from storage.db import init_db, upsert_users, insert_password_policy
    from storage.db import upsert_login_events, upsert_mfa_events
    from storage.db import upsert_oauth_tokens, upsert_oauth_events
    from storage.db import upsert_user_account_events

    init_db()

    requested = set(args.collectors.split(",")) if args.collectors else {
        "users", "policy", "logins", "mfa", "oauth", "user_accounts"
    }

    now = datetime.now(timezone.utc).isoformat()

    if "users" in requested:
        logging.info("=== Collector: users ===")
        from collectors import users as users_collector
        records, report_date = users_collector.collect()
        upsert_users(records, collected_at=now)
        print(f"  users: {len(records)} records for report date {report_date}")

    if "policy" in requested:
        logging.info("=== Collector: password_policy ===")
        from collectors import password_policy as pw_collector
        policy = pw_collector.collect()
        insert_password_policy(policy)
        print("  policy: org password policy collected")

    if "logins" in requested:
        logging.info("=== Collector: login_activity ===")
        from collectors import login_activity as login_collector
        events = login_collector.collect()
        upsert_login_events(events, collected_at=now)
        print(f"  logins: {len(events)} events")

    if "mfa" in requested:
        logging.info("=== Collector: mfa_events ===")
        from collectors import mfa_events as mfa_collector
        events = mfa_collector.collect()
        upsert_mfa_events(events, collected_at=now)
        print(f"  mfa: {len(events)} events")

    if "oauth" in requested:
        logging.info("=== Collector: oauth_tokens ===")
        from collectors import oauth_tokens as oauth_collector
        from storage.db import get_latest_users

        # Get user list for per-user tokens.list calls
        # If users weren't just collected, pull from DB
        user_emails = [u["email"] for u in get_latest_users() if not u.get("suspended")]
        if not user_emails:
            logging.warning(
                "No users in DB — run with --collectors users first, "
                "or include 'users' in the collector list"
            )
        else:
            tokens = oauth_collector.collect_current_tokens(user_emails)
            upsert_oauth_tokens(tokens, collected_at=now)
            print(f"  oauth tokens: {len(tokens)} active grants")

        token_events = oauth_collector.collect_token_events()
        upsert_oauth_events(token_events, collected_at=now)
        print(f"  oauth events: {len(token_events)} grant/revoke events")

    if "user_accounts" in requested:
        logging.info("=== Collector: user_account_events ===")
        from collectors import user_account_events as ua_collector
        events = ua_collector.collect()
        upsert_user_account_events(events, collected_at=now)
        print(f"  user account events: {len(events)} events")


def cmd_report(args):
    from dashboard.renderer import render_dashboard
    path = render_dashboard()
    print(f"Dashboard: {path}")
    if getattr(args, "open", False):
        webbrowser.open(f"file://{path}")


def main():
    parser = argparse.ArgumentParser(
        description="Google Workspace Identity Security Posture Dashboard",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: WARNING)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # collect
    collect_p = subparsers.add_parser("collect", help="Collect data from Google Workspace APIs")
    collect_p.add_argument(
        "--collectors",
        metavar="LIST",
        help="Comma-separated subset: users,policy,logins,mfa,oauth,user_accounts",
    )

    # report
    report_p = subparsers.add_parser("report", help="Generate HTML dashboard from stored data")
    report_p.add_argument("--open", action="store_true", help="Open in browser after generating")

    # run (collect + report)
    run_p = subparsers.add_parser("run", help="Collect data and generate HTML dashboard")
    run_p.add_argument(
        "--collectors",
        metavar="LIST",
        help="Comma-separated subset: users,policy,logins,mfa,oauth,user_accounts",
    )
    run_p.add_argument("--open", action="store_true", help="Open in browser after generating")

    args = parser.parse_args()
    _setup_logging(args.log_level)

    # Load .env
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    _check_env()

    if args.command in ("collect", "run"):
        cmd_collect(args)

    if args.command in ("report", "run"):
        cmd_report(args)


if __name__ == "__main__":
    main()
