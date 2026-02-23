import os
from dotenv import load_dotenv

load_dotenv()

SERVICE_ACCOUNT_FILE = os.getenv("GOOGLE_SERVICE_ACCOUNT_FILE", "credentials/service-account.json")
DELEGATED_ADMIN = os.getenv("GOOGLE_DELEGATED_ADMIN")
DOMAIN = os.getenv("GOOGLE_DOMAIN")
DB_PATH = os.getenv("DB_PATH", "data/posture.db")
REPORT_DIR = os.getenv("REPORT_OUTPUT_DIR", "reports/")

LOGIN_LOOKBACK_DAYS = int(os.getenv("LOGIN_LOOKBACK_DAYS", "7"))
MFA_LOOKBACK_DAYS = int(os.getenv("MFA_LOOKBACK_DAYS", "30"))
OAUTH_LOOKBACK_DAYS = int(os.getenv("OAUTH_LOOKBACK_DAYS", "30"))
USER_ACCOUNT_LOOKBACK_DAYS = int(os.getenv("USER_ACCOUNT_LOOKBACK_DAYS", "30"))

# OAuth scopes required for domain-wide delegation
SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",
    "https://www.googleapis.com/auth/admin.reports.usage.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
    "https://www.googleapis.com/auth/admin.directory.customer.readonly",
]

# Scope substrings that indicate high/medium risk for third-party OAuth apps
HIGH_RISK_SCOPE_PATTERNS = [
    "gmail.modify",
    "gmail.compose",
    "mail.google.com",
    "auth/drive",
    "auth/drive.file",
    "admin.directory.user",
    "admin.directory",
    "apps.groups",
    "calendar",
]

MEDIUM_RISK_SCOPE_PATTERNS = [
    "gmail.readonly",
    "gmail.send",
    "contacts",
    "spreadsheets",
    "documents",
    "presentations",
    "forms",
    "chat.messages",
]

# Thread pool size for per-user tokens.list calls
OAUTH_FETCH_WORKERS = 10

# Reports API: userUsageReport date offset (data is typically 2 days behind)
USAGE_REPORT_DATE_OFFSET_DAYS = 2
