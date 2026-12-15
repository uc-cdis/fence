import time

import flask
from authlib.oauth2.rfc6749.errors import (
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    OAuth2Error,
    UnauthorizedClientError,
    UnsupportedGrantTypeError,
)
from authlib.oauth2.rfc6749.grants import BaseGrant, TokenEndpointMixin
from authlib.oauth2.rfc6749.util import scope_to_list
from cdislogging import get_logger

from fence.auth import get_ip_information_string
from fence.config import config
from fence.models import GrantType, IssSubPairToUser
from fence.oidc.token_exchange import (
    get_requested_token_handler,
    get_subject_token_handler,
)
from fence.oidc.token_exchange.base import (
    DEFAULT_REQUESTED_TOKEN_TYPES,
    TOKEN_TYPE_ACCESS_TOKEN,
)

logger = get_logger(__name__)

GRANT_TYPE_TOKEN_EXCHANGE = GrantType.token_exchange.value


def _describe_client(client):
    """
    Return:
        str: ``client`` for a log line, which may be no client at all
    """
    return f"client '{client.client_id}'" if client else "no client"


class InvalidTargetError(OAuth2Error):
    """
    The authorization server is unable or unwilling to issue a token for the
    requested target service (the ``audience`` or ``resource`` parameter).

    https://datatracker.ietf.org/doc/html/rfc8693#section-2.2.2
    """

    error = "invalid_target"


class TokenExchangeGrant(BaseGrant, TokenEndpointMixin):
    """
    Implement the RFC 8693 token exchange grant.

    Which clients may make a request is up to the subject token's handler (see
    ``SubjectTokenHandler.token_endpoint_auth_methods`` and
    ``client_required``), so the grant has no client authentication methods of
    its own.
    """

    GRANT_TYPE = GRANT_TYPE_TOKEN_EXCHANGE

    def validate_token_request(self):
        """
        Validate the token exchange request along with the constraints in ``config["TOKEN_EXCHANGE"]``.

        Raises:
            OAuth2Error: if the request or the subject token is not acceptable
        """
        exchange_config = config.get("TOKEN_EXCHANGE") or {}

        if not exchange_config.get("enabled"):
            raise UnsupportedGrantTypeError(self.GRANT_TYPE)

        params = self.request.payload.data

        # the subject token's handler decides which clients may make the
        # request, so it is selected before the client is authenticated
        subject_token_type = params.get("subject_token_type")
        if not subject_token_type:
            raise InvalidRequestError("Missing 'subject_token_type' in request")
        subject_handler = get_subject_token_handler(subject_token_type)

        client = self._authenticate_client(subject_handler)
        self.request.client = client

        if params.get("actor_token") or params.get("actor_token_type"):
            raise InvalidRequestError(
                "Delegation is not supported; 'actor_token' must not be provided"
            )

        # TODO Add task token support
        if params.get("audience") or params.get("resource"):
            raise InvalidTargetError(
                "Token exchange does not support 'audience' or 'resource'"
            )

        subject_token = params.get("subject_token")
        if not subject_token:
            raise InvalidRequestError("Missing 'subject_token' in request")

        requested_token_type = (
            params.get("requested_token_type") or TOKEN_TYPE_ACCESS_TOKEN
        )
        requested_handler = get_requested_token_handler(requested_token_type)

        issuer = subject_handler.resolve_issuer(subject_token)
        policy = self._get_issuer_policy(exchange_config, issuer)

        # don't echo the issuer's policy back to the caller
        if subject_token_type not in (policy.get("allowed_subject_token_types") or []):
            logger.info(
                f"Rejecting token exchange: subject_token_type "
                f"'{subject_token_type}' is not allowed for issuer '{issuer}'"
            )
            raise InvalidRequestError(
                f"Unsupported 'subject_token_type={subject_token_type}'"
            )

        allowed_requested_token_types = (
            policy.get("allowed_requested_token_types", DEFAULT_REQUESTED_TOKEN_TYPES)
            or []
        )
        if requested_token_type not in allowed_requested_token_types:
            logger.info(
                f"Rejecting token exchange: requested_token_type "
                f"'{requested_token_type}' is not allowed for issuer '{issuer}'"
            )
            raise InvalidRequestError(
                f"Unsupported 'requested_token_type={requested_token_type}'"
            )

        allowed_clients = policy.get("allowed_clients") or []
        if allowed_clients and not (client and client.client_id in allowed_clients):
            rejected = (
                f"client_id '{client.client_id}' (client '{client.name}') is"
                if client
                else "a request with no client is"
            )
            logger.info(
                f"Rejecting token exchange: {rejected} not in the allowed_clients "
                f"list for issuer '{issuer}'"
            )
            raise UnauthorizedClientError(
                "This client is not authorized to exchange tokens from this issuer"
            )

        validated_subject = subject_handler.validate(
            subject_token, subject_token_type, issuer, client=client
        )

        self.subject_handler = subject_handler
        self.requested_handler = requested_handler
        self.requested_token_type = requested_token_type
        self.subject_token_type = subject_token_type
        self.issuer = issuer
        self.issuer_policy = policy
        self.validated_subject = validated_subject
        self.granted_scope = self._resolve_scope(client, policy)

        logger.info(
            f"Validated token exchange request from {_describe_client(client)} "
            f"for subject '{validated_subject.subject}' issued by '{issuer}' as "
            f"'{subject_token_type}'"
        )

    def _authenticate_client(self, subject_handler):
        """
        Authenticate the client as the subject token's handler allows.

        A request with no client credentials has no client, if the handler
        allows that. Credentials that are sent must authenticate: a failed
        authentication never falls back to an exchange with no client.

        Args:
            subject_handler (SubjectTokenHandler): the subject token's handler

        Return:
            fence.models.Client: the authenticated client, or None

        Raises:
            InvalidClientError: if the client cannot authenticate with one of
                the handler's methods, including when it sends no credentials
                but the handler requires a client
            UnauthorizedClientError: if the client is not registered for this
                grant
        """
        if not subject_handler.client_required and not self._has_client_credentials():
            return None

        client = self.server.authenticate_client(
            self.request, subject_handler.token_endpoint_auth_methods
        )
        self.server.send_signal("after_authenticate_client", client=client, grant=self)
        if not client.check_grant_type(self.GRANT_TYPE):
            raise UnauthorizedClientError(
                f"The client is not authorized to use 'grant_type={self.GRANT_TYPE}'"
            )
        return client

    def _has_client_credentials(self):
        """
        Return:
            bool: whether the request tries to identify a client at all, with an
                Authorization header or a client_id or client_secret parameter
        """
        params = self.request.payload.data
        return bool(
            self.request.headers.get("Authorization")
            or params.get("client_id")
            or params.get("client_secret")
        )

    def create_token_response(self):
        """
        Run the subject token handler's exchange, then issue the requested
        token for the user it resolved.

        Return:
            tuple: (status code, token response body, response headers)
        """
        client = self.request.client
        result = self.subject_handler.exchange(
            self.validated_subject, self.issuer_policy
        )

        scope = self.granted_scope
        if result.allowed_scopes is not None:
            scope = self._resolve_scope(
                client, self.issuer_policy, result.allowed_scopes
            )

        expires_in = self._resolve_expires_in(result)

        issued = self.requested_handler.issue(
            user=result.user,
            client=client,
            scope=scope,
            expires_in=expires_in,
        )

        # RFC 8693 section 2.2.1. the issued token is returned as
        # "access_token" whatever its type
        token = {
            "access_token": issued.token,
            "issued_token_type": issued.issued_token_type,
            "token_type": issued.token_type,
            "expires_in": issued.expires_in,
            "scope": " ".join(issued.scope),
        }

        self.request.user = result.user
        self.save_token(token)

        logger.info(
            f"Issued token via RFC 8693 exchange: {_describe_client(client)}, "
            f"user '{result.user.username}', subject token issuer "
            f"'{self.issuer}', issued token type "
            f"'{issued.issued_token_type}', scope '{token['scope']}', "
            f"expires_in {issued.expires_in}"
        )

        self._create_login_log(result.user, issued, status_code=200)

        return 200, token, self.TOKEN_RESPONSE_HEADER

    def _create_login_log(self, user, issued, status_code):
        """
        Record the exchange as a login audit log, since it authenticates the
        user to Fence the way a login does. ``client_id`` is the client that
        made the exchange, or None if there was none.

        Like the audit logs created after other requests, a failure to create
        this one is logged and does not fail the exchange.

        Args:
            user (fence.models.User): the user the issued token acts as
            issued (IssuedToken): the issued token
            status_code (int): the status code of the token response
        """
        issuer = self.issuer
        client = self.request.client
        additional_data = [
            f"grant_type:{self.GRANT_TYPE}",
            f"subject_token_type:{self.subject_token_type}",
            f"subject_token_issuer:{issuer}",
            f"issued_token_type:{issued.issued_token_type}",
        ] + [
            f"{header}:{value}"
            for header, value in flask.request.headers
            if "X-" in header
        ]
        try:
            flask.current_app.audit_service_client.create_login_log(
                request_url=flask.request.path,
                status_code=status_code,
                username=user.username,
                sub=user.id,
                # the Fence IdP name for issuers Fence also logs users in
                # through (e.g. RAS), the issuer itself otherwise
                idp=IssSubPairToUser.ISSUER_TO_IDP.get(issuer, issuer),
                client_id=client.client_id if client else None,
                additional_data=additional_data,
                ip=get_ip_information_string(),
            )
        except Exception:
            logger.exception(
                "Unable to create audit log for token exchange! Returning the "
                "token anyway..."
            )

    @staticmethod
    def _get_issuer_policy(exchange_config, issuer):
        """
        Select the policy for the subject token's (unverified) issuer.

        The unverified issuer is used for policy lookup ONLY. The subject token
        handler is then told to accept no other issuer, so the policy that was
        applied and the key that verified the token are bound to each other.

        Args:
            exchange_config (dict): ``config["TOKEN_EXCHANGE"]``
            issuer (str): from ``SubjectTokenHandler.resolve_issuer``

        Return:
            dict: the issuer's policy
        """
        allowed_issuers = exchange_config.get("allowed_subject_token_issuers") or {}
        if issuer not in allowed_issuers:
            logger.info(
                f"Rejecting token exchange: issuer '{issuer}' is not in "
                f"TOKEN_EXCHANGE.allowed_subject_token_issuers"
            )
            raise InvalidGrantError("The subject token is not acceptable")

        return allowed_issuers[issuer] or {}

    def _resolve_scope(self, client, policy, handler_scopes=None):
        """
        Resolve the scope of the issued token: the intersection of what was
        requested, what the client is allowed if there is a client, what the
        issuer's policy allows, and what the subject token handler allows if it
        restricted it. Never a superset of any of them.

        With no client, the issuer's ``allowed_scopes`` is what bounds the scope
        while the request is validated. If nothing bounds it, nothing is
        granted, so the exchange is rejected.

        Args:
            client (fence.models.Client): the authenticated client, or None
            policy (dict): the issuer's policy
            handler_scopes (set): ``TokenExchangeResult.allowed_scopes``, if the
                subject token handler set it

        Return:
            list: the granted scopes
        """
        bounds = [
            set(scopes)
            for scopes in (
                client.allowed_scopes if client else None,
                # an empty list is treated as unset, as the config validation does
                policy.get("allowed_scopes") or None,
                handler_scopes,
            )
            if scopes is not None
        ]
        allowed = set.intersection(*bounds) if bounds else set()

        requested = self.request.payload.scope
        if requested:
            requested_scopes = set(scope_to_list(requested))
            unavailable = requested_scopes - allowed
            if unavailable:
                raise InvalidScopeError(
                    f"Requested scopes are not available for this exchange: "
                    f"{' '.join(sorted(unavailable))}"
                )
            granted = requested_scopes
        else:
            granted = allowed

        # every Fence token carries openid; Client.check_requested_scopes
        # rejects any scope set without it
        if "openid" not in granted:
            if "openid" not in allowed:
                raise InvalidScopeError(
                    "The 'openid' scope is required but is not available for "
                    "this exchange"
                )
            granted = granted | {"openid"}

        return sorted(granted)

    def _resolve_expires_in(self, result):
        """
        Bound the issued token's lifetime by every authority behind it: the
        instance default, the issuer's cap, and the authority the subject token
        handler established. If this Fence issued the subject token, the issued
        token also expires no later than the subject token. A requested token
        type other than a Fence access token may opt out of that
        (``RequestedTokenHandler.may_outlive_fence_subject_token``); a Fence
        access token never can.

        Args:
            result (TokenExchangeResult): from the subject token handler

        Return:
            int: seconds until the issued token expires
        """
        now = int(time.time())

        candidates = [config["ACCESS_TOKEN_EXPIRES_IN"]]

        max_lifetime = self.issuer_policy.get("max_token_lifetime")
        if max_lifetime:
            candidates.append(int(max_lifetime))

        if result.expires_at is not None:
            candidates.append(int(result.expires_at) - now)

        # enforced here rather than left to each subject token handler, so a
        # Fence token can never be exchanged for a longer-lived one. The
        # access token type is checked by identifier rather than trusting its
        # handler's attribute, so no handler can let a Fence access token opt out
        if self.issuer == config["BASE_URL"] and (
            self.requested_token_type == TOKEN_TYPE_ACCESS_TOKEN
            or not self.requested_handler.may_outlive_fence_subject_token
        ):
            if self.validated_subject.expires_at is None:
                raise InvalidGrantError(
                    "The subject token does not expire, so no token can be issued "
                    "for it"
                )
            candidates.append(int(self.validated_subject.expires_at) - now)

        expires_in = min(candidates)
        if expires_in <= 0:
            raise InvalidGrantError(
                "The subject token's authority expires too soon to issue a token"
            )

        logger.debug(
            f"Clamped issued token lifetime to {expires_in}s from candidates "
            f"{candidates}"
        )
        return expires_in
