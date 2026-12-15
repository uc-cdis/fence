"""
Tests for the RFC 8693 token exchange grant.

https://datatracker.ietf.org/doc/html/rfc8693
"""

import re
import time
from unittest.mock import MagicMock, call, patch

import httpx2
import flask
import jwt
import pytest
from authlib.oauth2.rfc6749.errors import InvalidRequestError

import tests.utils.oauth2
from fence.config import config
from fence.models import ClientAuthType, IssSubPairToUser, User
from fence.oidc.token_exchange import (
    REQUESTED_TOKEN_HANDLERS,
    SUBJECT_TOKEN_HANDLERS,
    get_requested_token_handler,
    get_subject_token_handler,
)
from fence.oidc.token_exchange.base import (
    IssuedToken,
    RequestedTokenHandler,
    SubjectTokenHandler,
    TokenExchangeResult,
    ValidatedSubjectToken,
)
from fence.oidc.token_exchange.requested_handlers import (
    AccessTokenRequestedTokenHandler,
)
from fence.resources.audit.client import AUDIT_SCHEMA_CACHE
from tests.rfc8693.conftest import (
    TEST_ISSUER,
    TEST_ISSUER_WITH_PATH,
    TEST_SUBJECT,
    TOKEN_EXCHANGE_GRANT,
    TOKEN_TYPE_ACCESS_TOKEN,
    TOKEN_TYPE_GA4GH_PASSPORT,
    TOKEN_TYPE_JWT,
    UNTRUSTED_ISSUER,
    make_jwt,
    make_passport,
)

PATH_TOKEN = "/oauth2/token"


def exchange(client, exchange_client, **params):
    """
    POST a token exchange request to the token endpoint.

    Args:
        client (werkzeug.test.Client): flask test client
        exchange_client (dict): client_id/client_secret of the OAuth client,
            sent with HTTP Basic. Without a client_secret, the client_id is sent
            as a public client's. None sends no client credentials at all.
        params: form parameters, which override the token-exchange defaults

    Return:
        the flask test response
    """
    data = {"grant_type": TOKEN_EXCHANGE_GRANT}
    headers = {}
    if exchange_client and exchange_client.get("client_secret"):
        headers = tests.utils.oauth2.create_basic_header(
            exchange_client["client_id"], exchange_client["client_secret"]
        )
    elif exchange_client:
        data["client_id"] = exchange_client["client_id"]
    data.update(params)
    data = {k: v for k, v in data.items() if v is not None}
    return client.post(PATH_TOKEN, data=data, headers=headers)


@pytest.fixture(scope="function")
def synced_passport(
    mock_arborist_requests, mock_httpx_get_jwks, google_proxy_group, kid
):
    """
    Everything the passport sync touches, mocked out.
    """
    mock_arborist_requests({"arborist/auth/request": {"POST": ({"auth": True}, 200)}})
    yield


@pytest.fixture(scope="function")
def mock_httpx_get_jwks(app):
    """
    Serve Fence's own JWKS for any issuer's key lookup, so that passports signed
    with the test keypair validate.
    """
    keys = [keypair.public_key_to_jwk() for keypair in flask.current_app.keypairs]
    with patch("httpx2.get") as mock_get:
        mock_get.return_value = httpx2.Response(200, json={"keys": keys})
        yield mock_get


class TestRequestValidation:
    """
    Request-shape and policy checks, none of which should reach the passport
    sync.
    """

    def test_disabled_by_default(
        self, client, token_exchange_client, kid, rsa_private_key
    ):
        """Token exchange is off unless TOKEN_EXCHANGE.enabled is set."""
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "unsupported_grant_type"

    def test_client_without_grant(
        self, client, token_exchange_config, no_grant_client, kid, rsa_private_key
    ):
        """A client not registered for the grant cannot use it."""
        response = exchange(
            client,
            no_grant_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "unauthorized_client"

    def test_missing_subject_token(
        self, client, token_exchange_config, token_exchange_client
    ):
        response = exchange(
            client, token_exchange_client, subject_token_type=TOKEN_TYPE_JWT
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    def test_missing_subject_token_type(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    def test_actor_token_rejected(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """Delegation is not supported (RFC 8693 section 2.1)."""
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            actor_token="some-other-token",
            actor_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    @pytest.mark.parametrize("target_param", ["audience", "resource"])
    def test_target_rejected(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        kid,
        rsa_private_key,
        target_param,
    ):
        """RFC 8693 section 2.2.2: invalid_target for an unsupported target."""
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            **{target_param: "http://localhost/some-service"},
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_target"

    def test_untrusted_issuer(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        A passport from an issuer that is not allowlisted is rejected, and the
        error does not name the issuer or the allowlist.
        """
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key, issuer=UNTRUSTED_ISSUER),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert UNTRUSTED_ISSUER not in response.json.get("error_description", "")

    def test_untrusted_issuer_fetches_no_keys(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        The issuer check happens before any key resolution, so an untrusted
        issuer never causes an outbound request.
        """
        exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key, issuer=UNTRUSTED_ISSUER),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert not mock_httpx_get_jwks.called

    def test_subject_token_type_without_handler(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        A subject_token_type with no registered handler (access tokens have
        none) is rejected even if an issuer's policy allows it. Startup
        validation prevents this configuration; the grant does not rely on that.
        """
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_subject_token_types"
        ].append(TOKEN_TYPE_ACCESS_TOKEN)
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_ACCESS_TOKEN,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    def test_subject_token_type_not_allowed_for_issuer(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        A subject_token_type that has a handler, but is not in the issuer's
        allowed_subject_token_types, is rejected before any key is fetched.
        """
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_subject_token_types"
        ] = [TOKEN_TYPE_JWT]
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_GA4GH_PASSPORT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"
        assert not mock_httpx_get_jwks.called

    def test_requested_token_type_not_allowed_for_issuer(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        A requested_token_type that has a handler, but is not in the issuer's
        allowed_requested_token_types, is rejected before any key is fetched.
        """
        # an issuer whose tokens may only be exchanged for some other type
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_requested_token_types"
        ] = ["urn:example:params:oauth:token-type:other"]
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            requested_token_type=TOKEN_TYPE_ACCESS_TOKEN,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"
        assert not mock_httpx_get_jwks.called

    def test_passport_type_requires_a_passport(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        A JWT that is not a passport, sent as the GA4GH passport
        subject_token_type, is not what the client said it is: invalid_grant,
        rather than the unsupported_grant_type it gets as the generic JWT type.
        """
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_jwt(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_GA4GH_PASSPORT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        # rejected for not being a passport, not for failing validation
        assert "not a GA4GH passport" in response.json["error_description"]

    def test_passport_without_sub(
        self,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        Tests a passport with no 'sub' is rejected before anything is synced.
        """
        with patch(
            "fence.resources.ga4gh.passports.sync_gen3_users_authz_from_ga4gh_passports"
        ) as mock_sync:
            response = exchange(
                client,
                token_exchange_client,
                subject_token=make_passport(
                    kid, rsa_private_key, passport_claims={"sub": None}
                ),
                subject_token_type=TOKEN_TYPE_JWT,
            )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert not mock_sync.called

    def test_passport_without_openid_scope(
        self,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        Tests a passport without the 'openid' scope is rejected before anything is
        synced.
        """
        with patch(
            "fence.resources.ga4gh.passports.sync_gen3_users_authz_from_ga4gh_passports"
        ) as mock_sync, patch(
            "fence.oidc.token_exchange.subject_handlers.logger"
        ) as mock_logger:
            response = exchange(
                client,
                token_exchange_client,
                subject_token=make_passport(
                    kid,
                    rsa_private_key,
                    passport_claims={"scope": "ga4gh_passport_v1 email profile"},
                ),
                subject_token_type=TOKEN_TYPE_JWT,
            )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert not mock_sync.called
        # the description is deliberately generic; make sure this was rejected
        # for the scope and not for failing signature validation
        assert any(
            "'openid' scope" in str(call) for call in mock_logger.info.call_args_list
        )

    def test_non_passport_jwt_unsupported(
        self,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        Only passports are exchanged. A valid JWT from a trusted issuer that is
        not a passport is rejected without syncing anything or creating a user
        for its <iss, sub>.
        """
        with patch(
            "fence.resources.ga4gh.passports.sync_gen3_users_authz_from_ga4gh_passports"
        ) as mock_sync:
            response = exchange(
                client,
                token_exchange_client,
                subject_token=make_jwt(kid, rsa_private_key),
                subject_token_type=TOKEN_TYPE_JWT,
            )

        assert response.status_code == 400, response.json
        assert response.json["error"] == "unsupported_grant_type"
        # the grant being disabled is also unsupported_grant_type, but with no
        # description
        assert "not currently supported" in response.json["error_description"]
        assert not mock_sync.called
        assert (
            db_session.query(IssSubPairToUser)
            .filter_by(iss=TEST_ISSUER, sub=TEST_SUBJECT)
            .first()
            is None
        )

    def test_client_not_allowed_for_issuer(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        The 'https://sts.nih.gov' policy restricts exchange to one other client.
        """
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, issuer="https://sts.nih.gov"
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "unauthorized_client"

    def test_client_allowed_by_client_id(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        ``allowed_clients`` lists client_ids. A JWT sent as a passport gets
        past the client check and is then rejected for not being a passport.
        """
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_clients"
        ] = [token_exchange_client["client_id"]]
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_jwt(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_GA4GH_PASSPORT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert "not a GA4GH passport" in response.json["error_description"]

    def test_client_name_does_not_match_allowed_clients(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        ``allowed_clients`` is not matched against client names.
        """
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_clients"
        ] = [token_exchange_client["name"]]
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_jwt(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_GA4GH_PASSPORT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "unauthorized_client"

    def test_unsupported_requested_token_type(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            requested_token_type="urn:ietf:params:oauth:token-type:refresh_token",
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    def test_malformed_subject_token(
        self, client, token_exchange_config, token_exchange_client
    ):
        response = exchange(
            client,
            token_exchange_client,
            subject_token="not-a-jwt",
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_request"

    def test_scope_beyond_issuer_policy(
        self,
        client,
        token_exchange_config,
        token_exchange_client,
        mock_httpx_get_jwks,
        kid,
        rsa_private_key,
    ):
        """
        'data' is allowed for the client but not by the issuer's policy, so it
        cannot be granted.
        """
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            scope="openid data",
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_scope"


@patch("fence.resources.google.utils._create_proxy_group")
@patch("fence.scripting.fence_create.ArboristClient")
class TestTokenIssuance:
    """
    The happy path and the properties of the token it returns.
    """

    def test_exchange_passport_for_access_token(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        passport = make_passport(kid, rsa_private_key)

        response = exchange(
            client,
            token_exchange_client,
            subject_token=passport,
            subject_token_type=TOKEN_TYPE_JWT,
        )

        assert response.status_code == 200, response.json
        body = response.json

        # RFC 8693 section 2.2.1
        assert "access_token" in body
        assert body["issued_token_type"] == TOKEN_TYPE_ACCESS_TOKEN
        assert body["token_type"] == "Bearer"
        assert "expires_in" in body
        # a refresh token would outlive the visas that justified the exchange
        assert "refresh_token" not in body

        claims = jwt.decode(
            body["access_token"],
            options={"verify_signature": False},
            algorithms=["RS256"],
        )
        assert claims["iss"] == config["BASE_URL"]
        assert claims["azp"] == token_exchange_client["client_id"]
        assert claims["pur"] == "access"

        # identity came from the passport's own <iss, sub>
        user = db_session.query(User).filter_by(id=int(claims["sub"])).first()
        assert user is not None
        assert user.username == TEST_SUBJECT + TEST_ISSUER[len("https://") :]

    def test_passport_token_type_urn_accepted(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """The GA4GH-specific subject token type identifier also works."""
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_GA4GH_PASSPORT,
        )
        assert response.status_code == 200, response.json

    def test_requested_token_type_defaults_to_access_token(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        With an issuer's allowed_requested_token_types unset, its tokens can
        still be exchanged for access tokens.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        del token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_requested_token_types"
        ]

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            requested_token_type=TOKEN_TYPE_ACCESS_TOKEN,
        )
        assert response.status_code == 200, response.json
        assert response.json["issued_token_type"] == TOKEN_TYPE_ACCESS_TOKEN

    def test_scope_is_downscoped(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        With no scope requested, the granted scope is the intersection of the
        client's scopes and the issuer policy's -- not the client's full set.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        assert sorted(response.json["scope"].split(" ")) == ["openid", "user"]

    def test_requested_scope_is_honored(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
            scope="openid",
        )
        assert response.status_code == 200, response.json
        assert response.json["scope"] == "openid"

    def test_lifetime_clamped_by_issuer_policy(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """max_token_lifetime caps the issued token even when everything else
        allows longer."""
        mock_google_proxy_group.return_value = google_proxy_group
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "max_token_lifetime"
        ] = 60

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, passport_exp=int(time.time()) + 100000
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        assert response.json["expires_in"] == 60

    def test_lifetime_clamped_by_visa_expiration(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        A visa expiring sooner than the configured lifetime shortens the issued
        token.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        visa_lifetime = config["EXPIRED_AUTHZ_REMOVAL_JOB_FREQ_IN_SECONDS"] + 400
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, visa_exp=int(time.time()) + visa_lifetime
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        # the sync subtracts the authz removal job frequency from the earliest
        # visa expiration
        assert response.json["expires_in"] <= 400
        assert response.json["expires_in"] > 300

    def test_lifetime_clamped_by_passport_expiration(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        The issued token does not outlive the passport, even when its visas
        allow longer.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, passport_exp=int(time.time()) + 100
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        assert 0 < response.json["expires_in"] <= 100

    def test_passport_without_usable_visas(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key, visas=[]),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"

    def test_visas_for_a_different_subject_rejected_when_match_required(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Identity comes from the passport's <iss, sub>, so a passport whose visas
        assert a different subject would produce a token with no authorization.
        require_passport_subject_visa_match (on by default) rejects it instead.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        passport_subject_username = TEST_SUBJECT + TEST_ISSUER[len("https://") :]

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, visa_subject="some-other-subject"
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        # a rejected exchange must not leave a user behind
        assert (
            db_session.query(User).filter_by(username=passport_subject_username).first()
            is None
        )

    def test_visas_for_a_different_subject_allowed_when_match_not_required(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        With require_passport_subject_visa_match off, the exchange succeeds and
        the token is for the passport's own subject, not the visas' subject.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "require_passport_subject_visa_match"
        ] = False

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, visa_subject="some-other-subject"
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        claims = jwt.decode(
            response.json["access_token"],
            options={"verify_signature": False},
            algorithms=["RS256"],
        )
        user = db_session.query(User).filter_by(id=int(claims["sub"])).first()
        assert user.username == TEST_SUBJECT + TEST_ISSUER[len("https://") :]

    def test_deactivated_subject_without_visa_match(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Test deactivated users cannot token exchange.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "require_passport_subject_visa_match"
        ] = False

        passport_subject = User(
            username=TEST_SUBJECT + TEST_ISSUER[len("https://") :], active=False
        )
        db_session.add(passport_subject)
        iss_sub_pair = IssSubPairToUser(iss=TEST_ISSUER, sub=TEST_SUBJECT)
        iss_sub_pair.user = passport_subject
        db_session.add(iss_sub_pair)
        db_session.commit()

        passport = make_passport(
            kid, rsa_private_key, visa_subject="some-other-subject"
        )
        response = exchange(
            client,
            token_exchange_client,
            subject_token=passport,
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert "access_token" not in response.json

    def test_username_deny_regex_new_subject(
        self,
        mock_arborist,
        mock_google_proxy_group,
        monkeypatch,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Test blocked users cannot token exchange.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        # matches the username derived from the passport's <iss, sub>
        monkeypatch.setitem(
            config,
            "GLOBAL_USERNAME_DENY_REGEX",
            re.escape(TEST_ISSUER[len("https://") :]) + "$",
        )

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert "access_token" not in response.json

    def test_username_deny_regex_login_blocked_user(
        self,
        mock_arborist,
        mock_google_proxy_group,
        monkeypatch,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        RAS login maps <iss, sub> to the user before the deny regex is checked,
        so a user whose login was blocked is left in the database, active. The
        exchange must refuse them too.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        monkeypatch.setitem(config, "GLOBAL_USERNAME_DENY_REGEX", r".*@gmail\.com")

        blocked_user = User(username="someone@gmail.com")
        db_session.add(blocked_user)
        iss_sub_pair = IssSubPairToUser(iss=TEST_ISSUER, sub=TEST_SUBJECT)
        iss_sub_pair.user = blocked_user
        db_session.add(iss_sub_pair)
        db_session.commit()

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"
        assert "access_token" not in response.json

    def test_deactivated_user_unauthorized(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        The sync refuses to resolve a deactivated user its visas assert. That is
        an HTTP 401 rather than an RFC 6749 error response.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        deactivated_user = User(
            username=TEST_SUBJECT + TEST_ISSUER[len("https://") :], active=False
        )
        db_session.add(deactivated_user)
        iss_sub_pair = IssSubPairToUser(iss=TEST_ISSUER, sub=TEST_SUBJECT)
        iss_sub_pair.user = deactivated_user
        db_session.add(iss_sub_pair)
        db_session.commit()

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 401
        assert "access_token" not in response.get_data(as_text=True)

    def test_new_user_unauthorized_when_new_users_not_allowed(
        self,
        mock_arborist,
        mock_google_proxy_group,
        monkeypatch,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        With ALLOW_NEW_USER_ON_LOGIN off, the sync refuses to create a user for
        the visa identity. That is an HTTP 401 rather than an RFC 6749 error
        response, and no user is left behind.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        monkeypatch.setitem(config, "ALLOW_NEW_USER_ON_LOGIN", False)

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 401
        assert "access_token" not in response.get_data(as_text=True)
        assert (
            db_session.query(User)
            .filter_by(username=TEST_SUBJECT + TEST_ISSUER[len("https://") :])
            .first()
            is None
        )

    def test_new_passport_subject_unauthorized_when_new_users_not_allowed(
        self,
        mock_arborist,
        mock_google_proxy_group,
        monkeypatch,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Tests that new users cannot token exchange if ALLOW_NEW_USER_ON_LOGIN is false.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        monkeypatch.setitem(config, "ALLOW_NEW_USER_ON_LOGIN", False)
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "require_passport_subject_visa_match"
        ] = False

        visa_subject = "some-other-subject"
        db_session.add(User(username=visa_subject + TEST_ISSUER[len("https://") :]))
        db_session.commit()

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(
                kid, rsa_private_key, visa_subject=visa_subject
            ),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 401
        assert "access_token" not in response.get_data(as_text=True)
        assert (
            db_session.query(User)
            .filter_by(username=TEST_SUBJECT + TEST_ISSUER[len("https://") :])
            .first()
            is None
        )

    def test_same_passport_exchanged_twice(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Tests the second exchange of a passport is resolved from the passport cache
        and is not synced again, and still issues a token
        for the same user, bounded by the cached visa expiration.
        """
        from fence.resources.ga4gh import passports

        mock_google_proxy_group.return_value = google_proxy_group
        visa_lifetime = config["EXPIRED_AUTHZ_REMOVAL_JOB_FREQ_IN_SECONDS"] + 400
        passport = make_passport(
            kid, rsa_private_key, visa_exp=int(time.time()) + visa_lifetime
        )

        responses = []
        with patch(
            "fence.resources.ga4gh.passports.get_unvalidated_visas_from_valid_passport",
            wraps=passports.get_unvalidated_visas_from_valid_passport,
        ) as mock_validate_passport:
            for _ in range(2):
                responses.append(
                    exchange(
                        client,
                        token_exchange_client,
                        subject_token=passport,
                        subject_token_type=TOKEN_TYPE_JWT,
                    )
                )

        for response in responses:
            assert response.status_code == 200, response.json
        # the second exchange came from the cache
        assert mock_validate_passport.call_count == 1

        subjects = {
            jwt.decode(
                response.json["access_token"],
                options={"verify_signature": False},
                algorithms=["RS256"],
            )["sub"]
            for response in responses
        }
        assert len(subjects) == 1
        user = db_session.query(User).filter_by(id=int(subjects.pop())).first()
        assert user.username == TEST_SUBJECT + TEST_ISSUER[len("https://") :]

        # both are bounded by the visa expiration, which the second exchange
        # read back from the cache
        for response in responses:
            assert 300 < response.json["expires_in"] <= 400

    def test_passport_txn_logged_for_cached_passport(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        kid,
        rsa_private_key,
    ):
        """
        Tests the passport's own txn, not its visas' txn, is logged at INFO on
        every exchange, including a second exchange resolved from the passport
        cache.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        passport_txn = "passport-txn-123"
        passport = make_passport(
            kid, rsa_private_key, passport_claims={"txn": passport_txn}
        )

        with patch("fence.oidc.token_exchange.subject_handlers.logger") as mock_logger:
            for _ in range(2):
                response = exchange(
                    client,
                    token_exchange_client,
                    subject_token=passport,
                    subject_token_type=TOKEN_TYPE_JWT,
                )
                assert response.status_code == 200, response.json

        expected = call(
            f'Token exchange passport txn: "{passport_txn}" '
            f'(iss "{TEST_ISSUER}", sub "{TEST_SUBJECT}")'
        )
        assert mock_logger.info.call_args_list.count(expected) == 2


@pytest.fixture(scope="function")
def audit_service_requests(monkeypatch):
    """
    Enable login audit logs, with an audit schema version that includes
    ``additional_data``, and mock the audit-service.

    Yields:
        the mocked ``requests`` module the audit-service client uses
    """
    monkeypatch.setitem(config, "ENABLE_AUDIT_LOGS", {"login": True})
    AUDIT_SCHEMA_CACHE.clear()
    AUDIT_SCHEMA_CACHE.set(
        "audit_schema",
        {"login": {"version": 2.1}, "presigned_url": {"version": 1.0}},
    )
    with patch("fence.resources.audit.client.requests") as mock_requests:
        mock_requests.post.return_value = MagicMock(status_code=201)
        yield mock_requests
    AUDIT_SCHEMA_CACHE.clear()


@patch("fence.resources.google.utils._create_proxy_group")
@patch("fence.scripting.fence_create.ArboristClient")
class TestAuditLog:
    """
    A successful exchange is recorded as a login audit log, attributed to the
    client that made it.
    """

    def test_exchange_creates_login_audit_log(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        db_session,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        audit_service_requests,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json

        user = (
            db_session.query(User)
            .filter_by(username=TEST_SUBJECT + TEST_ISSUER[len("https://") :])
            .first()
        )
        audit_service_requests.post.assert_called_once_with(
            "http://audit-service/log/login",
            json={
                "request_url": PATH_TOKEN,
                "status_code": 200,
                "username": user.username,
                "sub": user.id,
                "idp": IssSubPairToUser.ISSUER_TO_IDP.get(TEST_ISSUER, TEST_ISSUER),
                "fence_idp": None,
                "shib_idp": None,
                "client_id": token_exchange_client["client_id"],
                "additional_data": [
                    f"grant_type:{TOKEN_EXCHANGE_GRANT}",
                    f"subject_token_type:{TOKEN_TYPE_JWT}",
                    f"subject_token_issuer:{TEST_ISSUER}",
                    f"issued_token_type:{TOKEN_TYPE_ACCESS_TOKEN}",
                ],
                "ip": "flask.request.remote_addr=127.0.0.1 x_forwarded_headers=[]",
            },
        )

    def test_audit_failure_does_not_fail_exchange(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        audit_service_requests,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        audit_service_requests.post.return_value = MagicMock(status_code=500)

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        assert audit_service_requests.post.called

    def test_rejected_exchange_creates_no_audit_log(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        audit_service_requests,
        kid,
        rsa_private_key,
    ):
        """
        Rejected during create_token_response, after the request was
        validated: there are no usable visas.
        """
        mock_google_proxy_group.return_value = google_proxy_group
        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key, visas=[]),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 400, response.json
        assert not audit_service_requests.post.called

    def test_no_audit_log_when_login_audit_disabled(
        self,
        mock_arborist,
        mock_google_proxy_group,
        client,
        monkeypatch,
        token_exchange_config,
        token_exchange_client,
        synced_passport,
        google_proxy_group,
        audit_service_requests,
        kid,
        rsa_private_key,
    ):
        mock_google_proxy_group.return_value = google_proxy_group
        monkeypatch.setitem(config, "ENABLE_AUDIT_LOGS", {"login": False})

        response = exchange(
            client,
            token_exchange_client,
            subject_token=make_passport(kid, rsa_private_key),
            subject_token_type=TOKEN_TYPE_JWT,
        )
        assert response.status_code == 200, response.json
        assert not audit_service_requests.post.called


#: A token type with no real handler, for registering a fake one.
FAKE_TOKEN_TYPE = "urn:example:params:oauth:token-type:fake"
#: A requested token type with no real handler, for registering a fake one.
FAKE_REQUESTED_TOKEN_TYPE = "urn:example:params:oauth:token-type:fake-requested"


class TestHandlerDispatch:
    """
    The grant reaches token-type behavior only through the handler registries,
    so supporting a new type is one handler and one registry entry.
    """

    @pytest.fixture(scope="function")
    def fake_handler(self, db_session, token_exchange_config):
        """
        Register a subject token handler for FAKE_TOKEN_TYPE that accepts any
        token as a fixed user, and allow the type for TEST_ISSUER.

        Yields:
            the handler class. Set its ``allowed_scopes`` to have it restrict
            scope. Its ``validate_calls`` records the ``(subject_token_type,
            issuer)`` of every ``validate`` call, and its ``exchange_calls``
            records the ``issuer_policy`` of every ``exchange`` call.
        """
        user = User(username="fake-handler-user")
        db_session.add(user)
        db_session.commit()

        class FakeSubjectTokenHandler(SubjectTokenHandler):
            allowed_scopes = None
            validate_calls = []
            exchange_calls = []

            def resolve_issuer(self, subject_token):
                return TEST_ISSUER

            def validate(self, subject_token, subject_token_type, issuer, client):
                FakeSubjectTokenHandler.validate_calls.append(
                    (subject_token_type, issuer)
                )
                return ValidatedSubjectToken(
                    encoded_token=subject_token,
                    issuer=issuer,
                    subject="fake-subject",
                    expires_at=int(time.time()) + 120,
                )

            def exchange(self, validated_token, issuer_policy):
                FakeSubjectTokenHandler.exchange_calls.append(issuer_policy)
                return TokenExchangeResult(
                    user=user,
                    expires_at=validated_token.expires_at,
                    allowed_scopes=FakeSubjectTokenHandler.allowed_scopes,
                )

        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_subject_token_types"
        ].append(FAKE_TOKEN_TYPE)
        with patch.dict(
            SUBJECT_TOKEN_HANDLERS, {FAKE_TOKEN_TYPE: FakeSubjectTokenHandler}
        ):
            yield FakeSubjectTokenHandler

    def test_dispatches_to_registered_handler(
        self, client, db_session, token_exchange_client, fake_handler
    ):
        response = exchange(
            client,
            token_exchange_client,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )

        assert response.status_code == 200, response.json
        assert response.json["issued_token_type"] == TOKEN_TYPE_ACCESS_TOKEN
        # the grant applied its own policy and lifetime clamp
        assert sorted(response.json["scope"].split(" ")) == ["openid", "user"]
        assert 0 < response.json["expires_in"] <= 120

        assert fake_handler.validate_calls == [(FAKE_TOKEN_TYPE, TEST_ISSUER)]
        (issuer_policy,) = fake_handler.exchange_calls
        assert FAKE_TOKEN_TYPE in issuer_policy["allowed_subject_token_types"]

        claims = jwt.decode(
            response.json["access_token"],
            options={"verify_signature": False},
            algorithms=["RS256"],
        )
        user = db_session.query(User).filter_by(id=int(claims["sub"])).first()
        assert user.username == "fake-handler-user"

    def test_handler_narrows_scope(self, client, token_exchange_client, fake_handler):
        fake_handler.allowed_scopes = {"openid"}
        response = exchange(
            client,
            token_exchange_client,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 200, response.json
        assert response.json["scope"] == "openid"

    def test_handler_narrowing_rejects_requested_scope(
        self, client, token_exchange_client, fake_handler
    ):
        """
        A scope the client asked for that the handler then rules out is an
        error, not a silent downscope.
        """
        fake_handler.allowed_scopes = {"openid"}
        response = exchange(
            client,
            token_exchange_client,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
            scope="openid user",
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_scope"

    def test_unregistered_types_rejected(self):
        with pytest.raises(InvalidRequestError):
            get_subject_token_handler(FAKE_TOKEN_TYPE)
        with pytest.raises(InvalidRequestError):
            get_requested_token_handler(FAKE_TOKEN_TYPE)


class TestFenceIssuedSubjectToken:
    """
    A token issued for a subject token that Fence issued never outlives it, so
    exchanging Fence tokens cannot extend access indefinitely.
    """

    @pytest.fixture(scope="function")
    def fence_issued_handler(self, db_session, token_exchange_config):
        """
        Register a subject token handler for FAKE_TOKEN_TYPE whose tokens this
        Fence issued, and allow the type for BASE_URL. The handler leaves the
        issued token's lifetime unbounded, so any bound comes from the grant.

        Yields:
            the handler class. Set its ``subject_expires_at`` to choose when the
            subject token expires.
        """
        user = User(username="fence-issued-subject-user")
        db_session.add(user)
        db_session.commit()

        class FenceIssuedSubjectTokenHandler(SubjectTokenHandler):
            subject_expires_at = None

            def resolve_issuer(self, subject_token):
                return config["BASE_URL"]

            def validate(self, subject_token, subject_token_type, issuer, client):
                return ValidatedSubjectToken(
                    encoded_token=subject_token,
                    issuer=issuer,
                    subject=str(user.id),
                    expires_at=FenceIssuedSubjectTokenHandler.subject_expires_at,
                )

            def exchange(self, validated_token, issuer_policy):
                return TokenExchangeResult(user=user)

        token_exchange_config["allowed_subject_token_issuers"][config["BASE_URL"]] = {
            "allowed_subject_token_types": [FAKE_TOKEN_TYPE],
            "allowed_clients": [],
        }
        with patch.dict(
            SUBJECT_TOKEN_HANDLERS, {FAKE_TOKEN_TYPE: FenceIssuedSubjectTokenHandler}
        ):
            yield FenceIssuedSubjectTokenHandler

    def test_access_token_bounded_by_fence_subject_token(
        self, client, token_exchange_client, fence_issued_handler
    ):
        fence_issued_handler.subject_expires_at = int(time.time()) + 120
        response = exchange(
            client,
            token_exchange_client,
            subject_token="a-fence-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 200, response.json
        # rather than ACCESS_TOKEN_EXPIRES_IN
        assert 0 < response.json["expires_in"] <= 120

    def test_fence_subject_token_without_expiration_rejected(
        self, client, token_exchange_client, fence_issued_handler
    ):
        response = exchange(
            client,
            token_exchange_client,
            subject_token="a-fence-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"

    def test_access_token_cannot_opt_out(
        self, client, token_exchange_client, fence_issued_handler
    ):
        """
        Tests a Fence access token never outlives a Fence subject token, even if
        the handler registered for it says it may.
        """

        class OutlivingAccessTokenHandler(AccessTokenRequestedTokenHandler):
            may_outlive_fence_subject_token = True

        fence_issued_handler.subject_expires_at = int(time.time()) + 120
        with patch.dict(
            REQUESTED_TOKEN_HANDLERS,
            {TOKEN_TYPE_ACCESS_TOKEN: OutlivingAccessTokenHandler},
        ):
            response = exchange(
                client,
                token_exchange_client,
                subject_token="a-fence-token",
                subject_token_type=FAKE_TOKEN_TYPE,
            )
        assert response.status_code == 200, response.json
        assert 0 < response.json["expires_in"] <= 120

    def test_other_requested_token_type_may_outlive_fence_subject_token(
        self, client, token_exchange_config, token_exchange_client, fence_issued_handler
    ):
        """
        Tests the bound is per requested token type: a type other than a Fence
        access token can opt out of it.
        """

        class OutlivingRequestedTokenHandler(RequestedTokenHandler):
            may_outlive_fence_subject_token = True

            def issue(self, user, client, scope, expires_in):
                return IssuedToken(
                    token="an-outliving-token",
                    issued_token_type=FAKE_REQUESTED_TOKEN_TYPE,
                    token_type="N_A",
                    expires_in=expires_in,
                    scope=scope,
                )

        token_exchange_config["allowed_subject_token_issuers"][config["BASE_URL"]][
            "allowed_requested_token_types"
        ] = [FAKE_REQUESTED_TOKEN_TYPE]
        fence_issued_handler.subject_expires_at = int(time.time()) + 120
        with patch.dict(
            REQUESTED_TOKEN_HANDLERS,
            {FAKE_REQUESTED_TOKEN_TYPE: OutlivingRequestedTokenHandler},
        ):
            response = exchange(
                client,
                token_exchange_client,
                subject_token="a-fence-token",
                subject_token_type=FAKE_TOKEN_TYPE,
                requested_token_type=FAKE_REQUESTED_TOKEN_TYPE,
            )
        assert response.status_code == 200, response.json
        assert response.json["issued_token_type"] == FAKE_REQUESTED_TOKEN_TYPE
        assert response.json["expires_in"] == config["ACCESS_TOKEN_EXPIRES_IN"]


class TestClientRule:
    """
    Which clients may make an exchange is up to the subject token's handler.
    Passports keep the default: a confidential client.
    """

    @pytest.fixture(scope="function")
    def client_rule_handler(self, db_session, token_exchange_config):
        """
        Register a subject token handler for FAKE_TOKEN_TYPE that accepts any
        token as a fixed user, and allow the type for TEST_ISSUER.

        Yields:
            the handler class. Set its ``token_endpoint_auth_methods`` and
            ``client_required`` to change its client rule. Its
            ``validate_clients`` records the client of every ``validate`` call.
        """
        user = User(username="client-rule-user")
        db_session.add(user)
        db_session.commit()

        class ClientRuleSubjectTokenHandler(SubjectTokenHandler):
            validate_clients = []

            def resolve_issuer(self, subject_token):
                return TEST_ISSUER

            def validate(self, subject_token, subject_token_type, issuer, client):
                ClientRuleSubjectTokenHandler.validate_clients.append(client)
                return ValidatedSubjectToken(
                    encoded_token=subject_token,
                    issuer=issuer,
                    subject="client-rule-subject",
                    expires_at=int(time.time()) + 120,
                )

            def exchange(self, validated_token, issuer_policy):
                return TokenExchangeResult(
                    user=user, expires_at=validated_token.expires_at
                )

        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_subject_token_types"
        ].append(FAKE_TOKEN_TYPE)
        with patch.dict(
            SUBJECT_TOKEN_HANDLERS, {FAKE_TOKEN_TYPE: ClientRuleSubjectTokenHandler}
        ):
            yield ClientRuleSubjectTokenHandler

    @pytest.fixture(scope="function")
    def no_client_handler(self, client_rule_handler):
        """``client_rule_handler``, accepting a request with no client."""
        client_rule_handler.token_endpoint_auth_methods = [
            ClientAuthType.none.value,
            ClientAuthType.basic.value,
            ClientAuthType.post.value,
        ]
        client_rule_handler.client_required = False
        return client_rule_handler

    @pytest.mark.parametrize("client_kind", ["none", "public"])
    def test_passport_requires_confidential_client(
        self,
        client,
        token_exchange_config,
        public_token_exchange_client,
        client_kind,
        kid,
        rsa_private_key,
    ):
        exchange_client = (
            public_token_exchange_client if client_kind == "public" else None
        )
        with patch(
            "fence.oidc.token_exchange.subject_handlers.validate_jwt"
        ) as mock_validate_jwt:
            response = exchange(
                client,
                exchange_client,
                subject_token=make_passport(kid, rsa_private_key),
                subject_token_type=TOKEN_TYPE_JWT,
            )
        assert response.status_code == 401, response.json
        assert response.json["error"] == "invalid_client"
        # rejected before the passport was even looked at
        assert not mock_validate_jwt.called

    def test_handler_accepts_public_client(
        self, client, public_token_exchange_client, client_rule_handler
    ):
        client_rule_handler.token_endpoint_auth_methods = [ClientAuthType.none.value]
        response = exchange(
            client,
            public_token_exchange_client,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 200, response.json

        (validate_client,) = client_rule_handler.validate_clients
        assert validate_client.client_id == public_token_exchange_client["client_id"]
        claims = jwt.decode(
            response.json["access_token"],
            options={"verify_signature": False},
            algorithms=["RS256"],
        )
        assert claims["azp"] == public_token_exchange_client["client_id"]

    def test_handler_allows_no_client(self, client, no_client_handler):
        response = exchange(
            client,
            None,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 200, response.json
        assert no_client_handler.validate_clients == [None]
        # bounded by the issuer's allowed_scopes, with no client to bound it
        assert sorted(response.json["scope"].split(" ")) == ["openid", "user"]
        claims = jwt.decode(
            response.json["access_token"],
            options={"verify_signature": False},
            algorithms=["RS256"],
        )
        assert claims["azp"] == ""

    def test_failed_client_authentication_is_not_treated_as_no_client(
        self, client, token_exchange_client, no_client_handler
    ):
        response = exchange(
            client,
            {**token_exchange_client, "client_secret": "not-the-secret"},
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 401, response.json
        assert response.json["error"] == "invalid_client"
        assert no_client_handler.validate_clients == []

    def test_no_client_rejected_by_allowed_clients(
        self, client, token_exchange_config, token_exchange_client, no_client_handler
    ):
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER][
            "allowed_clients"
        ] = [token_exchange_client["client_id"]]
        response = exchange(
            client,
            None,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "unauthorized_client"
        assert no_client_handler.validate_clients == []

    def test_no_client_without_issuer_scopes_rejected(
        self, client, token_exchange_config, no_client_handler
    ):
        """
        Tests that with no client and no allowed_scopes for the issuer, nothing
        bounds the scope, so nothing is granted.
        """
        token_exchange_config["allowed_subject_token_issuers"][TEST_ISSUER].pop(
            "allowed_scopes"
        )
        response = exchange(
            client,
            None,
            subject_token="an-opaque-token",
            subject_token_type=FAKE_TOKEN_TYPE,
        )
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_scope"


class TestIssuerKeyResolution:
    """
    Which URL Fence fetches a subject token issuer's public keys from.

    ``authutils.token.core.get_keys_url`` derives that URL from the issuer
    string alone: it tries ``<iss>/.well-known/openid-configuration`` and uses
    the ``jwks_uri`` it advertises, falling back to ``<iss>/jwt/keys`` if that
    request fails or advertises nothing. An issuer whose URL carries a path is
    therefore only resolvable if the path survives into the key URL, and getting
    it wrong looks identical to a missing key at the call site.

    The other tests here mock ``httpx2.get`` to answer any URL, so they cannot
    tell a correct key URL from a wrong one. These assert the URL directly.

    Both cases stop at key lookup: the served JWKS deliberately omits the
    passport's kid, so the exchange fails with ``invalid_grant`` after the keys
    are fetched but before any sync.
    """

    #: A key set that resolves (``get_pem_key`` treats a [kid, pem] pair with no
    #: 'kty' as already-PEM) but does not contain the kid the passport is signed
    #: with, so no signature is ever verified against it.
    JWKS_WITHOUT_TEST_KID = {
        "keys": [
            [
                "some-other-kid",
                "-----BEGIN PUBLIC KEY-----\nnot-a-real-key\n-----END PUBLIC KEY-----\n",
            ]
        ]
    }

    @staticmethod
    def _exchange_recording_urls(client, exchange_client, passport, responder):
        """
        Run an exchange with ``httpx2.get`` patched to answer via ``responder``,
        recording every URL requested.

        Args:
            responder (Callable[[str], httpx2.Response]): given a URL, return the
                response to serve for it
        Return:
            tuple: (list of requested URLs, the flask test response)
        """
        requested = []

        def fake_get(url, *args, **kwargs):
            requested.append(str(url))
            return responder(str(url))

        try:
            with patch("httpx2.get", side_effect=fake_get):
                response = exchange(
                    client,
                    exchange_client,
                    subject_token=passport,
                    subject_token_type=TOKEN_TYPE_JWT,
                )
            return requested, response
        finally:
            # the app fixture outlives this test; don't leave the mock issuer's
            # keys cached on it
            flask.current_app.jwt_public_keys.pop(TEST_ISSUER_WITH_PATH, None)

    def test_key_url_falls_back_to_jwt_keys_under_issuer_path(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        With no discovery document, the keys are fetched from '/jwt/keys'
        beneath the full issuer URL -- not beneath its host, which is the
        failure this pins down.
        """

        def responder(url):
            if url.endswith("/.well-known/openid-configuration"):
                return httpx2.Response(404, text="not found")
            return httpx2.Response(200, json=self.JWKS_WITHOUT_TEST_KID)

        requested, response = self._exchange_recording_urls(
            client,
            token_exchange_client,
            make_passport(kid, rsa_private_key, issuer=TEST_ISSUER_WITH_PATH),
            responder,
        )

        assert requested == [
            f"{TEST_ISSUER_WITH_PATH}/.well-known/openid-configuration",
            f"{TEST_ISSUER_WITH_PATH}/jwt/keys",
        ]
        # reached key lookup rather than failing earlier for another reason
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"

    def test_key_url_uses_jwks_uri_from_discovery(
        self, client, token_exchange_config, token_exchange_client, kid, rsa_private_key
    ):
        """
        When the issuer serves a discovery document, its 'jwks_uri' is used
        as-is and the '/jwt/keys' fallback is not requested.
        """
        jwks_uri = "https://keys.example.com/some/other/location"

        def responder(url):
            if url.endswith("/.well-known/openid-configuration"):
                return httpx2.Response(
                    200,
                    json={"issuer": TEST_ISSUER_WITH_PATH, "jwks_uri": jwks_uri},
                )
            return httpx2.Response(200, json=self.JWKS_WITHOUT_TEST_KID)

        requested, response = self._exchange_recording_urls(
            client,
            token_exchange_client,
            make_passport(kid, rsa_private_key, issuer=TEST_ISSUER_WITH_PATH),
            responder,
        )

        assert requested == [
            f"{TEST_ISSUER_WITH_PATH}/.well-known/openid-configuration",
            jwks_uri,
        ]
        assert f"{TEST_ISSUER_WITH_PATH}/jwt/keys" not in requested
        assert response.status_code == 400, response.json
        assert response.json["error"] == "invalid_grant"


class TestDiscovery:
    def test_grant_advertised_when_enabled(self, client, token_exchange_config):
        response = client.get("/.well-known/openid-configuration")
        assert TOKEN_EXCHANGE_GRANT in response.json["grant_types_supported"]

    def test_grant_not_advertised_when_disabled(self, client):
        response = client.get("/.well-known/openid-configuration")
        assert TOKEN_EXCHANGE_GRANT not in response.json["grant_types_supported"]
