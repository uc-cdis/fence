import bcrypt
import collections
from functools import wraps
import logging
import json
from random import SystemRandom
import re
import string
import requests
from urllib.parse import urlencode, urlparse
from urllib.parse import parse_qs, urlsplit, urlunsplit
import sys

from cdislogging import get_logger
import flask
from werkzeug.datastructures import ImmutableMultiDict

from fence.models import Client, User, query_for_user
from fence.errors import NotFound, UserError
from fence.config import config
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oauth2.rfc6749.errors import InvalidScopeError

rng = SystemRandom()
alphanumeric = string.ascii_uppercase + string.ascii_lowercase + string.digits
logger = get_logger(__name__)


def random_str(length):
    return "".join(rng.choice(alphanumeric) for _ in range(length))


def json_res(data):
    return flask.Response(json.dumps(data), mimetype="application/json")


def fetch_url_data(url: str, format: str, expected_status_code: int = 200) -> str:
    """
    Perform a GET request and return the raw response data.
    Using this function instead of making the request directly in the caller function allows us
    to mock the returned data in unit tests.

    Args:
        url (str): URL to GET

    Returns:
        str: raw response data
    """
    res = requests.get(url)
    assert res.status_code == expected_status_code, f"Unable to fetch data from '{url}'"
    if format == "text":
        return res.text
    elif format == "json":
        return res.json()
    raise Exception(f"Unknown 'fetch_url_data' format '{format}'")


def generate_client_credentials(confidential):
    """
    Generate a new client ID. If the client is confidential, also generate a new client secret.
    The unhashed secret should be returned to the user and the hashed secret should be stored
    in the database for later use.

    Args:
        confidential (bool): true if the client is confidential, false if it is public

    Returns:
        tuple: (client ID, unhashed client secret or None, hashed client secret or None)
    """
    client_id = random_str(40)
    client_secret = None
    hashed_secret = None
    if confidential:
        client_secret = random_str(55)
        hashed_secret = bcrypt.hashpw(
            client_secret.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")
    return client_id, client_secret, hashed_secret


def create_client(
    DB,
    username=None,
    urls=[],
    name="",
    description="",
    auto_approve=False,
    is_admin=False,
    grant_types=None,
    confidential=True,
    arborist=None,
    policies=None,
    allowed_scopes=None,
    expires_in=None,
    jwks=None,
):
    if jwks is not None and not confidential:
        raise ValueError("A JWKS can only be registered on a confidential client")
    client_id, client_secret, hashed_secret = generate_client_credentials(confidential)
    if arborist is not None:
        arborist.create_client(client_id, policies)
    driver = get_SQLAlchemyDriver(DB)
    auth_method = "client_secret_basic" if confidential else "none"
    if jwks is not None:
        auth_method = "private_key_jwt"

    allowed_scopes = allowed_scopes or config["CLIENT_ALLOWED_SCOPES"]
    _extra_prefixes = tuple(config.get("EXTRA_ALLOWED_SCOPE_PREFIXES", []))
    _extra_literals = frozenset(config.get("EXTRA_ALLOWED_SCOPES", []))
    non_extra_scopes = [
        s
        for s in allowed_scopes
        if not (
            (_extra_prefixes and s.startswith(_extra_prefixes)) or s in _extra_literals
        )
    ]
    if not set(non_extra_scopes).issubset(set(config["CLIENT_ALLOWED_SCOPES"])):
        raise ValueError(
            "Each allowed scope must be one of: {}".format(
                config["CLIENT_ALLOWED_SCOPES"]
            )
        )

    if "openid" not in allowed_scopes:
        allowed_scopes.append("openid")
        logger.warning('Adding required "openid" scope to list of allowed scopes.')

    with driver.session as s:
        user = None
        if username:
            user = query_for_user(session=s, username=username)
            if not user:
                user = User(username=username, is_admin=is_admin)
                s.add(user)

        if s.query(Client).filter(Client.name == name).first():
            if arborist is not None:
                arborist.delete_client(client_id)
            raise Exception("client {} already exists".format(name))

        client = Client(
            client_id=client_id,
            client_secret=hashed_secret,
            user=user,
            redirect_uris=urls,
            allowed_scopes=" ".join(allowed_scopes),
            description=description,
            name=name,
            auto_approve=auto_approve,
            grant_types=grant_types,
            is_confidential=confidential,
            token_endpoint_auth_method=auth_method,
            expires_in=expires_in,
            jwks=jwks,
        )
        s.add(client)
        s.commit()

    return client_id, client_secret


def hash_secret(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        has_secret = "client_secret" in flask.request.form
        has_client_id = "client_id" in flask.request.form
        if flask.request.form and has_secret and has_client_id:
            form = flask.request.form.to_dict()
            with flask.current_app.db.session as session:
                client = (
                    session.query(Client)
                    .filter(Client.client_id == form["client_id"])
                    .first()
                )
                if client:
                    form["client_secret"] = bcrypt.hashpw(
                        form["client_secret"].encode("utf-8"),
                        client.client_secret.encode("utf-8"),
                    ).decode("utf-8")
                flask.request.form = ImmutableMultiDict(form)

        return f(*args, **kwargs)

    return wrapper


def wrap_list_required(f):
    @wraps(f)
    def wrapper(d, *args, **kwargs):
        data_is_a_list = False
        if isinstance(d, list):
            d = {"data": d}
            data_is_a_list = True
        if not data_is_a_list:
            return f(d, *args, **kwargs)
        else:
            result = f(d, *args, **kwargs)
            return result["data"]

    return wrapper


@wrap_list_required
def convert_key(d, converter):
    if isinstance(d, str) or not isinstance(d, collections.Iterable):
        return d

    new = {}
    for k, v in d.items():
        new_v = v
        if isinstance(v, dict):
            new_v = convert_key(v, converter)
        elif isinstance(v, list):
            new_v = list()
            for x in v:
                new_v.append(convert_key(x, converter))
        new[converter(k)] = new_v
    return new


@wrap_list_required
def convert_value(d, converter):
    if isinstance(d, str) or not isinstance(d, collections.Iterable):
        return converter(d)

    new = {}
    for k, v in d.items():
        new_v = v
        if isinstance(v, dict):
            new_v = convert_value(v, converter)
        elif isinstance(v, list):
            new_v = list()
            for x in v:
                new_v.append(convert_value(x, converter))
        new[k] = converter(new_v)
    return new


def to_underscore(s):
    s1 = re.sub("(.)([A-Z][a-z]+)", r"\1_\2", s)
    return re.sub("([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def strip(s):
    if isinstance(s, str):
        return s.strip()
    return s


def clear_cookies(response):
    """
    Set all cookies to empty and expired.
    """
    for cookie_name in list(flask.request.cookies.keys()):
        response.set_cookie(key=cookie_name, value="", expires=0, httponly=True)


def get_error_params(error, description):
    params = ""
    if error:
        args = {"error": error, "error_description": description}
        params = urlencode(args)
    return params


def append_query_params(original_url, **kwargs):
    """
    Add additional query string arguments to the given url.

    Example call:
        new_url = append_query_params(
            original_url, error='this is an error',
            another_arg='this is another argument')
    """
    scheme, netloc, path, query_string, fragment = urlsplit(original_url)
    query_params = parse_qs(query_string)
    if kwargs is not None:
        for key, value in kwargs.items():
            query_params[key] = [value]

    new_query_string = urlencode(query_params, doseq=True)
    new_url = urlunsplit((scheme, netloc, path, new_query_string, fragment))
    return new_url


def split_url_and_query_params(url):
    scheme, netloc, path, query_string, fragment = urlsplit(url)
    query_params = parse_qs(query_string)
    url = urlunsplit((scheme, netloc, path, None, fragment))
    return url, query_params


def send_email(from_email, to_emails, subject, text, smtp_domain):
    """
    Send email to group of emails using mail gun api.

    https://app.mailgun.com/

    Args:
        from_email(str): from email
        to_emails(list): list of emails to receive the messages
        text(str): the text message
        smtp_domain(dict): smtp domain server

            {
                "smtp_hostname": "smtp.mailgun.org",
                "default_login": "postmaster@mailgun.planx-pla.net",
                "api_url": "https://api.mailgun.net/v3/mailgun.planx-pla.net",
                "smtp_password": "password", # pragma: allowlist secret
                "api_key": "api key" # pragma: allowlist secret
            }

    Returns:
        Http response

    Exceptions:
        KeyError

    """
    if smtp_domain not in config["GUN_MAIL"] or not config["GUN_MAIL"].get(
        smtp_domain
    ).get("smtp_password"):
        raise NotFound(
            "SMTP Domain '{}' does not exist in configuration for GUN_MAIL or "
            "smtp_password was not provided. "
            "Cannot send email.".format(smtp_domain)
        )

    api_key = config["GUN_MAIL"][smtp_domain].get("api_key", "")
    email_url = config["GUN_MAIL"][smtp_domain].get("api_url", "") + "/messages"

    return requests.post(
        email_url,
        auth=("api", api_key),
        data={"from": from_email, "to": to_emails, "subject": subject, "text": text},
    )


def get_valid_expiration_from_request(
    expiry_param="expires_in", max_limit=None, default=None
):
    """
    Thin wrapper around get_valid_expiration; looks for default query parameter "expires_in"
    in flask request, unless a different parameter name was specified.
    """
    return get_valid_expiration(
        flask.request.args.get(expiry_param), max_limit=max_limit, default=default
    )


def get_valid_expiration(requested_expiration, max_limit=None, default=None):
    """
    If requested_expiration is not a positive integer and not None, throw error.
    If max_limit is provided and requested_expiration exceeds max_limit,
      return max_limit.
    If requested_expiration is None, return default (which may also be None).
    Else return requested_expiration.
    """
    if requested_expiration is None:
        return default
    try:
        rv = int(requested_expiration)
        assert rv > 0
        if max_limit:
            rv = min(rv, max_limit)
        return rv
    except (ValueError, AssertionError):
        raise UserError(
            "Requested expiry must be a positive integer; instead got {}".format(
                requested_expiration
            )
        )


def _print_func_name(function):
    return "{}.{}".format(function.__module__, function.__name__)


def _print_kwargs(kwargs):
    return ", ".join("{}={}".format(k, repr(v)) for k, v in list(kwargs.items()))


def log_backoff_retry(details):
    args_str = ", ".join(map(str, details["args"]))
    kwargs_str = (
        (", " + _print_kwargs(details["kwargs"])) if details.get("kwargs") else ""
    )
    func_call_log = "{}({}{})".format(
        _print_func_name(details["target"]), args_str, kwargs_str
    )
    logging.warning(
        "backoff: call {func_call} delay {wait:0.1f} seconds after {tries} tries".format(
            func_call=func_call_log, **details
        )
    )


def log_backoff_giveup(details):
    args_str = ", ".join(map(str, details["args"]))
    kwargs_str = (
        (", " + _print_kwargs(details["kwargs"])) if details.get("kwargs") else ""
    )
    func_call_log = "{}({}{})".format(
        _print_func_name(details["target"]), args_str, kwargs_str
    )
    logging.error(
        "backoff: gave up call {func_call} after {tries} tries; exception: {exc}".format(
            func_call=func_call_log, exc=sys.exc_info(), **details
        )
    )


def exception_do_not_retry(error):
    def _is_status(code):
        return (
            str(getattr(error, "code", None)) == code
            or str(getattr(error, "status", None)) == code
            or str(getattr(error, "status_code", None)) == code
        )

    if _is_status("409") or _is_status("404"):
        return True

    return False


def get_from_cache(item_id, memory_cache, db_cache_table, db_cache_table_id_field="id"):
    """
    Attempt to get a cached item and store in memory cache from db if necessary.

    NOTE: This requires custom implementation for putting items in the db cache table.
    """
    # try to retrieve from local in-memory cache
    rv, expires_at = memory_cache.get(item_id, (None, 0))
    if expires_at > expiry:
        return rv

    # try to retrieve from database cache
    if hasattr(flask.current_app, "db"):  # we don't have db in startup
        with flask.current_app.db.session as session:
            cache = (
                session.query(db_cache_table)
                .filter(
                    getattr(db_cache_table, db_cache_table_id_field, None) == item_id
                )
                .first()
            )
            if cache and cache.expires_at and cache.expires_at > expiry:
                rv = dict(cache)

                # store in memory cache
                memory_cache[item_id] = rv, cache.expires_at
                return rv


def get_SQLAlchemyDriver(db_conn_url):
    from userdatamodel.driver import SQLAlchemyDriver

    # override userdatamodel's `setup_db` function which creates tables
    # and runs database migrations, because Alembic handles that now.
    # TODO move userdatamodel code to Fence and remove dependencies to it
    SQLAlchemyDriver.setup_db = lambda _: None
    return SQLAlchemyDriver(db_conn_url)


# Default settings to control usage of backoff library.
DEFAULT_BACKOFF_SETTINGS = {
    "on_backoff": log_backoff_retry,
    "on_giveup": log_backoff_giveup,
    "max_tries": config["DEFAULT_BACKOFF_SETTINGS_MAX_TRIES"],
    "giveup": exception_do_not_retry,
}


# SMART scope prefixes (SMART App Launch 2.0 + SMART Backend Services)
_SMART_SCOPE_PREFIXES = ("patient/", "user/", "system/", "launch/")
_SMART_SCOPE_LITERALS = frozenset(
    ["openid", "fhirUser", "profile", "online_access", "offline_access", "launch"]
)


def _is_smart_scope(scope: str) -> bool:
    return scope.startswith(_SMART_SCOPE_PREFIXES) or scope in _SMART_SCOPE_LITERALS


_RESOURCE_SCOPE_RE = re.compile(
    r"^(?P<prefix>patient|user|system)/(?P<resource>\*|[A-Za-z]+)"
    r"\.(?P<permissions>[A-Za-z*]+)(?P<query>\?.*)?$"
)
_V2_PERMISSION_LETTERS = frozenset("cruds")


def _scope_is_covered(requested: str, registered: str) -> bool:
    """
    Return True if a scope registered on a client grants the requested scope.

    Exact matches are always covered. Beyond that, SMART resource scopes
    (``patient/``, ``user/``, ``system/``) follow SMART's own narrowing rules:

    - a wildcard resource (``user/*.rs``) covers any single resource (``user/Patient.rs``)
    - SMART v2 permission letters may be narrowed (``rs`` covers ``r`` and ``s``)
    - a scope with a granular filter (``patient/Condition.rs?category=x``) is covered
      by the same scope without a filter, but a registered filtered scope only
      covers exactly itself

    Nothing ever widens: the prefix must match, and the requested resource and
    permissions must be within the registered ones.
    """
    if requested == registered:
        return True
    req = _RESOURCE_SCOPE_RE.match(requested)
    reg = _RESOURCE_SCOPE_RE.match(registered)
    if not req or not reg:
        return False
    if req["prefix"] != reg["prefix"]:
        return False
    if reg["resource"] not in ("*", req["resource"]):
        return False
    if reg["query"] is not None and reg["query"] != req["query"]:
        return False
    req_perms, reg_perms = req["permissions"], reg["permissions"]
    if req_perms == reg_perms:
        return True
    return (
        set(req_perms) <= _V2_PERMISSION_LETTERS
        and set(reg_perms) <= _V2_PERMISSION_LETTERS
        and set(req_perms) <= set(reg_perms)
    )


def _scopes_covered_by_client(scopes, client) -> bool:
    registered = client.allowed_scopes
    return all(
        any(_scope_is_covered(scope, granted) for granted in registered)
        for scope in scopes
    )


def _requires_user_context(scope: str) -> bool:
    """Return True for SMART scopes that require a logged-in user (not Backend Services)."""
    return _is_smart_scope(scope) and not scope.startswith("system/")


def validate_scopes(request_scopes, client):
    if not client:
        raise Exception("Client object is None")

    if request_scopes:
        scopes = scope_to_list(request_scopes)

        is_smart_request = any(_is_smart_scope(scope) for scope in scopes)

        if is_smart_request:
            # Backend Services use only system/ scopes — openid is not required or expected.
            # User-facing SMART flows (authorization_code, EHR launch) MUST include openid.
            needs_user_context = any(_requires_user_context(scope) for scope in scopes)
            if needs_user_context and "openid" not in scopes:
                logger.debug(
                    "SMART user-facing request lacks 'openid'. Requested: %s",
                    " ".join(scopes),
                )
                raise InvalidScopeError("Failed to Authorize due to unsupported scope")

            # Every requested scope, SMART or not, must be covered by a scope registered
            # on the client (an exact match, or SMART narrowing of a registered
            # wildcard, see _scope_is_covered). EXTRA_ALLOWED_SCOPE_PREFIXES /
            # EXTRA_ALLOWED_SCOPES only widen what can be registered at client creation;
            # they never exempt a request from this check. Client.check_requested_scopes
            # is not used here because it demands 'openid', which Backend Services
            # (system/ only) requests do not carry.
            if not _scopes_covered_by_client(scopes, client):
                logger.debug(
                    "SMART request scopes %s not all in client allowed scopes %s",
                    scopes,
                    client.scope,
                )
                raise InvalidScopeError("Failed to Authorize due to unsupported scope")
            return True

        if not client.check_requested_scopes(set(scopes)):
            logger.debug(
                "Request Scope are "
                + " ".join(scopes)
                + " but client supported scopes are "
                + client.scope
            )
            raise InvalidScopeError("Failed to Authorize due to unsupported scope")

    return True


def strtobool(val: str) -> bool:
    """Convert a string representation of truth to true (1) or false (0).

    True values are 'y', 'yes', 't', 'true', 'on', and '1'; false values
    are 'n', 'no', 'f', 'false', 'off', and '0'.  Raises ValueError if
    'val' is anything else.
    """
    val = val.lower()
    if val in ("y", "yes", "t", "true", "on", "1"):
        return True
    elif val in ("n", "no", "f", "false", "off", "0"):
        return False
    else:
        raise ValueError(f"invalid truth value {val!r}")


def allowed_login_redirects():
    """
    Determine which redirects a login redirect endpoint (``/login/google``, etc) should
    be allowed to redirect back to after login. By default this includes the base URL
    from this flask application, and also includes the redirect URLs registered for any
    OAuth clients.

    Return:
        List[str]: allowed redirect URLs
    """
    allowed = list(config.get("LOGIN_REDIRECT_WHITELIST", []))
    allowed.append(config["BASE_URL"])
    with flask.current_app.db.session as session:
        clients = session.query(Client).all()
        for client in clients:
            if isinstance(client.redirect_uris, list):
                allowed.extend(client.redirect_uris)
            elif isinstance(client.redirect_uris, str):
                allowed.append(client.redirect_uris)
    return {domain(url) for url in allowed}


def domain(url):
    """
    Return just the domain for a URL, no schema or path etc. This is to consistently
    compare different URLs from flask, the config, and from the user.

    A URL whose authority is present but whose scheme is omitted ("//host/path") names
    a different host while still starting with a slash, so it is parsed rather than
    treated as a path on this application. Browsers normalize backslashes to forward
    slashes in the authority position, so "/\\host" and "\\\\host" get the same
    treatment.

    Control characters are not handled here: a URL like "/\\t/host" reads as a path
    to this function but not to Werkzeug, which is why
    ``fence.blueprints.login.redirect.validate_redirect`` rejects them before
    calling this.
    """
    if not url:
        return ""
    normalized = url.replace("\\", "/")
    if normalized.startswith("//"):
        return urlparse(normalized).netloc
    if normalized.startswith("/"):
        return urlparse(config["BASE_URL"]).netloc
    return urlparse(url).netloc
