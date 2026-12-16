import flask
from functools import wraps
import traceback
import time
from types import MappingProxyType
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from cdislogging import get_logger

from fence.config import config
from flask.wrappers import Request
from fence.jwt.validate import validate_jwt
from fence.auth import get_user_from_claims


logger = get_logger(__name__)

BULK_DOWNLOAD_ENDPOINTS = frozenset(
    ["/data/download/bulk", "/ga4gh/drs/v1/objects/access"]
)
# Single-file download view -> its GUID argument. Matches any method (DRS
# Passports come by POST).
SINGLE_FILE_DOWNLOAD_VIEWS = MappingProxyType(
    {"data.download_file": "file_id", "ga4gh.get_ga4gh_signed_url": "object_id"}
)


def is_audit_enabled(category=None):
    enable_audit_logs = config["ENABLE_AUDIT_LOGS"] or {}
    if category:
        return enable_audit_logs and enable_audit_logs.get(category, False)
    return enable_audit_logs and any(v for v in enable_audit_logs.values())


def _clean_authorization_request_url(request_url):
    """
    Remove sensitive data from request URLs.
    """
    parsed_url = urlparse(request_url)
    query_params = dict(parse_qsl(parsed_url.query, keep_blank_values=True))
    # specifically look for code and state parameters (commonly used in OAuth redirects)
    # and replace their values with "redacted":
    for param in ["code", "state"]:
        if param in query_params:
            query_params[param] = "redacted"
    # rebuild the URL with the sanitized query params:
    url_parts = list(parsed_url)
    url_parts[4] = urlencode(query=query_params)
    request_url = urlunparse(url_parts)
    return request_url


def create_audit_log_for_request(response, duration):
    """
    Right before returning the response to the user (see `after_this_request`
    in `enable_audit_logging` decorator), record an audit log. The data we
    need to record the logs are stored in `flask.g.audit_data` before reaching
    this code. Bulk presigned url endpoints send one log per file.

    TODO The audit service has the ability to record presigned URL "upload" logs but we are not
    currently sending those logs. We would need to:
    - add the `@enable_audit_logging` decorator to `init_multipart_upload` (single upload requests
    are handled by `get_signed_url_for_file` which is already decorated).
    - update this function to send the appropriate data when those endpoints are called.
    - add upload unit tests to `test_audit_service.py`.
    """
    try:
        method = flask.request.method
        endpoint = flask.request.path
        audit_data = getattr(flask.g, "audit_data", {})
        request_url = endpoint
        if flask.request.query_string:
            # could use `flask.request.url` but we don't want the root URL
            request_url += f"?{flask.request.query_string.decode('utf-8')}"

        if flask.request.endpoint in SINGLE_FILE_DOWNLOAD_VIEWS:
            guid = flask.request.view_args[
                SINGLE_FILE_DOWNLOAD_VIEWS[flask.request.endpoint]
            ]
            audit_data.get("additional_data", []).append(f"duration:{duration}")
            audit_data.get("additional_data", []).append(
                f"bytes:{response.content_length}"
            )
            audit_data.get("additional_data", []).append(f"http_method:{method}")
            flask.current_app.audit_service_client.create_presigned_url_log(
                status_code=response.status_code,
                request_url=request_url,
                guid=guid,
                action="download",
                **audit_data,
            )
        elif method == "GET" and endpoint.startswith("/login/"):
            request_url = _clean_authorization_request_url(request_url)
            if audit_data:  # ignore login calls with no `username`/`sub`/`idp`
                flask.current_app.audit_service_client.create_login_log(
                    status_code=response.status_code,
                    request_url=request_url,
                    **audit_data,
                )
        elif method == "POST" and endpoint in BULK_DOWNLOAD_ENDPOINTS:
            request_url = _clean_authorization_request_url(request_url)
            additional_data = audit_data.get("additional_data", []) + [
                f"duration:{duration}",
                f"http_method:{method}",
            ]
            flask.current_app.audit_service_client.create_presigned_url_logs(
                [
                    {
                        **file_log,
                        "request_url": request_url,
                        "action": "download",
                        "additional_data": list(additional_data),
                        "bulk": True,
                    }
                    for file_log in audit_data.get("bulk_files", [])
                ]
            )

    except Exception:
        # TODO monitor this somehow
        traceback.print_exc()
        logger.error(f"!!! Unable to create audit log! Returning response anyway...")

    return response


def create_log_for_request(request: Request):
    """
    Right before processing the request (see `enable_request_logging` decorator),
    record a log entry.
    """
    claims = validate_jwt()
    username = get_user_from_claims(claims).username if "sub" in claims else "None"
    client_id = claims.get("azp", "None") or "None"
    method = request.method
    endpoint = request.path
    request_url = endpoint
    if request.query_string:
        # could use `request.url` but we don't want the root URL
        request_url += f"?{request.query_string.decode('utf-8')}"
    request_url = _clean_authorization_request_url(request_url)
    logger.info(
        f"Incoming request: user=%s, client=%s, method=%s, endpoint=%s, request_url=%s",
        username,
        client_id,
        method,
        endpoint,
        request_url,
    )


def enable_request_logging(f):
    """
    This decorator should be added to any API endpoint for which we want to
    write a log entry to the local fence logs.
    """

    @wraps(f)
    def wrapper(*args, **kwargs):
        create_log_for_request(flask.request)
        return f(*args, **kwargs)

    return wrapper


def enable_audit_logging(f):
    """
    This decorator should be added to any API endpoint for which we want to
    push audit logs into the **audit-service**. The audit-service logs serve a very
    specific use case where we need some of the audit log entries available via audit-service.
    For most of the cases, local logs will suffice, and therefore one should consider using
    the enable_request_logging decorator instead.

    This decorator should also not be added to non-audited endpoints, so that performance is not impacted.

    The `create_audit_log_for_request_decorator` decorator is only added
    if auditing is enabled, so that performance is not impacted when auditing
    is disabled.
    Possible improvement: pass a "category" argument to `is_audit_enabled`.

    NOTE: This decorator is not enough to enable audit logging for an endpoint.
    Logic must be added to `create_audit_log_for_request()` and the audit
    service might need to be updated to handle new types of data.
    """

    @wraps(f)
    def wrapper(*args, **kwargs):
        start_time = time.time()

        def create_audit_log_for_request_decorator(response):
            duration = time.time() - start_time
            return create_audit_log_for_request(response, duration=duration)

        if is_audit_enabled():
            # we can't add the `after_this_request` and
            # `create_audit_log_for_request_decorator` decorators to the
            # functions directly, because `is_audit_enabled` depends on
            # the config being loaded
            flask.after_this_request(create_audit_log_for_request_decorator)
        return f(*args, **kwargs)

    return wrapper
