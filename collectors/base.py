"""
Base module: Google API authentication and shared utilities.

All collectors use build_service() to get an authenticated API client,
and paginate() to safely walk through paginated list responses.
"""

import time
import logging

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from google.oauth2 import service_account

from config.settings import SERVICE_ACCOUNT_FILE, DELEGATED_ADMIN, SCOPES

logger = logging.getLogger(__name__)

_MAX_BACKOFF_SECONDS = 64


def build_service(api_name: str, api_version: str):
    """
    Return an authenticated googleapiclient Resource.

    Uses a service account with domain-wide delegation to impersonate
    the configured super-admin, giving access to Admin SDK APIs.
    """
    if not DELEGATED_ADMIN:
        raise EnvironmentError(
            "GOOGLE_DELEGATED_ADMIN is not set in .env. "
            "It must be a super-admin email address."
        )

    try:
        credentials = service_account.Credentials.from_service_account_file(
            SERVICE_ACCOUNT_FILE,
            scopes=SCOPES,
        ).with_subject(DELEGATED_ADMIN)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Service account key not found at '{SERVICE_ACCOUNT_FILE}'. "
            "Download it from Google Cloud Console and place it there."
        )

    return build(api_name, api_version, credentials=credentials, cache_discovery=False)


def paginate(request_factory, result_key: str, **kwargs):
    """
    Generic paginator for Admin SDK list methods.

    Args:
        request_factory: A callable that accepts pageToken=... and any
                         extra kwargs, and returns an executable request.
                         Typically a lambda wrapping a service method call.
        result_key:      The key in the response dict that holds the list
                         of items (e.g. "usageReports", "items", "tokens").
        **kwargs:        Additional keyword arguments forwarded to request_factory.

    Yields:
        Individual items from each page of results.

    Handles:
        - HTTP 429 (rate limit) and 500 (server error) with exponential backoff
        - Automatic nextPageToken chaining
        - Empty result pages (returns without error)
    """
    page_token = None
    retries = 0

    while True:
        try:
            response = request_factory(pageToken=page_token, **kwargs).execute()
            retries = 0  # reset on success
        except HttpError as exc:
            status = exc.resp.status
            if status in (429, 500, 503) and retries < 6:
                wait = min(2 ** retries + 1, _MAX_BACKOFF_SECONDS)
                logger.warning(
                    "HTTP %s from API, retrying in %ss (attempt %s)",
                    status, wait, retries + 1,
                )
                time.sleep(wait)
                retries += 1
                continue
            # Surface clear error for auth/permission failures
            if status == 403:
                logger.error(
                    "HTTP 403 Forbidden. Check that domain-wide delegation is "
                    "configured and that the delegated admin (%s) is a super-admin.",
                    DELEGATED_ADMIN,
                )
            raise

        items = response.get(result_key, [])
        yield from items

        page_token = response.get("nextPageToken")
        if not page_token:
            break


def extract_param(parameters: list, name: str, value_key: str = "value"):
    """
    Extract a named parameter value from a Reports API event parameters list.

    Reports API events embed parameters as:
        [{"name": "login_type", "value": "google_password"}, ...]

    Args:
        parameters: The list of parameter dicts from the event.
        name:       The parameter name to look up.
        value_key:  Which value field to return: "value", "boolValue", "intValue".

    Returns:
        The parameter value, or None if not found.
    """
    for param in parameters or []:
        if param.get("name") == name:
            return param.get(value_key)
    return None
