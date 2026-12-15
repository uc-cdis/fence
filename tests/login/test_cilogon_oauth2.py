import pytest
from unittest.mock import MagicMock, patch

from fence import Oauth2ClientBase
from fence.resources.openid.cilogon_oauth2 import CilogonOauth2Client


@pytest.fixture
def mock_settings():
    """Fixture to create mock settings."""
    return {
        "client_id": "mock_client_id",
        "client_secret": "mock_client_secret",
        "redirect_url": "https://mock-redirect.com",
        "scope": "openid email profile",
    }


@pytest.fixture
def mock_logger():
    """Fixture to create a mock logger."""
    return MagicMock()


@pytest.fixture
def cilogon_client(mock_settings, mock_logger):
    """Fixture to create a CilogonOauth2Client instance."""
    return CilogonOauth2Client(mock_settings, mock_logger)


@pytest.fixture
def oauth2_client():
    """Fixture to create an instance of Oauth2ClientBase with a mocked session."""
    mock_settings = {
        "client_id": "mock_client_id",
        "client_secret": "mock_client_secret",
        "redirect_url": "https://mock-redirect.com",
        "scope": "openid email profile",
        "discovery_url": "https://mock-discovery.com",
    }
    mock_logger = MagicMock()

    client = Oauth2ClientBase(mock_settings, mock_logger, idp="MockIDP")
    client.session = MagicMock()

    return client


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.__init__")
def test_cilogon_client_init(mock_super_init, mock_settings, mock_logger):
    """
    Test that the CilogonOauth2Client initializes correctly and calls the parent class.
    """
    client = CilogonOauth2Client(mock_settings, mock_logger)

    mock_super_init.assert_called_once_with(
        mock_settings,
        mock_logger,
        scope="openid email profile",
        idp="CILogon",
        HTTP_PROXY=None,
    )

    assert (
        client.DISCOVERY_URL == "https://cilogon.org/.well-known/openid-configuration"
    )


@patch(
    "fence.resources.openid.idp_oauth2.Oauth2ClientBase.get_value_from_discovery_doc"
)
def test_get_auth_url(mock_get_value_from_discovery_doc, app, oauth2_client):
    """
    Test that get_auth_url correctly constructs the authorization URL.
    """
    mock_get_value_from_discovery_doc.return_value = "https://cilogon.org/authorize"
    oauth2_client.session.create_authorization_url.return_value = (
        "https://mock-auth-url.com",
        None,
    )

    auth_url = oauth2_client.get_auth_url()

    assert auth_url == "https://mock-auth-url.com"
    mock_get_value_from_discovery_doc.assert_called_once_with(
        "authorization_endpoint", ""
    )
    oauth2_client.session.create_authorization_url.assert_called_once_with(
        "https://cilogon.org/authorize", prompt="login"
    )


@patch(
    "fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_value_from_discovery_doc"
)
@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_success(
    mock_get_jwt_claims_identity,
    mock_get_value_from_discovery_doc,
    app,
    cilogon_client,
):
    """
    Test that get_auth_info correctly extracts user claims when authentication is successful.
    """
    mock_get_value_from_discovery_doc.side_effect = [
        "https://cilogon.org/oauth2/token",
        "https://cilogon.org/oauth2/certs",
    ]

    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = cilogon_client.get_auth_info("mock_code")

    assert auth_info == {"sub": "mock_user_id"}
    mock_get_value_from_discovery_doc.assert_any_call(
        "token_endpoint", "https://cilogon.org/oauth2/token"
    )
    mock_get_value_from_discovery_doc.assert_any_call(
        "jwks_uri", "https://cilogon.org/oauth2/certs"
    )
    mock_get_jwt_claims_identity.assert_called_once_with(
        "https://cilogon.org/oauth2/token",
        "https://cilogon.org/oauth2/certs",
        "mock_code",
    )


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_missing_sub(mock_get_jwt_claims_identity, app, cilogon_client):
    """
    Test that get_auth_info returns an error when 'sub' claim is missing.
    """
    mock_get_jwt_claims_identity.return_value = (
        {},  # No 'sub' in claims
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = cilogon_client.get_auth_info("mock_code")

    assert auth_info == {"error": "Can't get user's CILogon sub"}


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_exception(mock_get_jwt_claims_identity, cilogon_client):
    """
    Test that get_auth_info handles exceptions and logs an error.
    """
    mock_get_jwt_claims_identity.side_effect = Exception("Test Exception")

    auth_info = cilogon_client.get_auth_info("mock_code")

    assert "error" in auth_info
    assert "Can't get your CILogon sub" in auth_info["error"]
    cilogon_client.logger.exception.assert_called_once_with("Can't get user info")


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_configured_user_id_field(
    mock_get_jwt_claims_identity, app, mock_settings, mock_logger
):
    """
    Test that get_auth_info uses the configured `user_id_field` instead of "sub".
    """
    mock_settings["user_id_field"] = "email"
    client = CilogonOauth2Client(mock_settings, mock_logger)
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id", "email": "user@example.com"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = client.get_auth_info("mock_code")

    assert auth_info == {"email": "user@example.com", "sub": "mock_user_id"}


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_configured_user_id_field_missing(
    mock_get_jwt_claims_identity, app, mock_settings, mock_logger
):
    """
    Test that get_auth_info returns an error when the configured `user_id_field`
    claim is missing.
    """
    mock_settings["user_id_field"] = "email"
    client = CilogonOauth2Client(mock_settings, mock_logger)
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = client.get_auth_info("mock_code")

    assert auth_info == {"error": "Can't get user's CILogon email"}


@pytest.mark.parametrize(
    "cilogon_settings,expected_username_field",
    [
        ({}, "sub"),
        ({"user_id_field": ""}, "sub"),
        ({"user_id_field": "email"}, "email"),
    ],
)
def test_cilogon_callback_username_field(
    app, monkeypatch, cilogon_settings, expected_username_field
):
    """
    Test that CilogonCallback uses the configured `user_id_field` as the
    username field and falls back to "sub".
    """
    from fence.blueprints.login.cilogon import CilogonCallback
    from fence.config import config

    monkeypatch.setitem(config["OPENID_CONNECT"], "cilogon", cilogon_settings)
    monkeypatch.setattr(app, "cilogon_client", MagicMock(), raising=False)

    with app.app_context():
        callback = CilogonCallback()

    assert callback.username_field == expected_username_field


@pytest.mark.parametrize(
    "query_string, expected_extra_params",
    [
        ("", {}),
        (
            "idp=urn%3Amace%3Aincommon%3Auchicago.edu",
            {"idphint": "urn:mace:incommon:uchicago.edu"},
        ),
    ],
)
def test_cilogon_get_auth_url_idphint(
    app, cilogon_client, query_string, expected_extra_params
):
    """
    Test that CilogonOauth2Client.get_auth_url forwards the `idp` query parameter
    to CILogon as `idphint`, and does not store it in the session: the IdP recorded
    in audit logs and metrics only comes from the `idp` claim at callback.
    """
    import flask

    cilogon_client.session = MagicMock()
    cilogon_client.session.create_authorization_url.return_value = (
        "https://mock-auth-url.com",
        None,
    )
    with patch.object(
        cilogon_client,
        "get_value_from_discovery_doc",
        return_value="https://cilogon.org/authorize",
    ):
        with app.test_request_context(f"/login/cilogon?{query_string}"):
            auth_url = cilogon_client.get_auth_url()
            session_upstream_idp = flask.session.get("upstream_idp")
            session_shib_idp = flask.session.get("shib_idp")

    assert auth_url == "https://mock-auth-url.com"
    cilogon_client.session.create_authorization_url.assert_called_once_with(
        "https://cilogon.org/authorize", prompt="login", **expected_extra_params
    )
    assert session_upstream_idp is None
    assert session_shib_idp is None


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_hidden_idp(
    mock_get_jwt_claims_identity, app, monkeypatch, cilogon_client
):
    """
    Test that get_auth_info rejects a login through an IdP listed in HIDE_IDPS,
    based on the `idp` claim returned by CILogon.
    """
    from fence.config import config
    from fence.errors import Forbidden

    monkeypatch.setitem(config, "HIDE_IDPS", ["urn:mace:incommon:osu.edu"])
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id", "idp": "urn:mace:incommon:osu.edu"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        with pytest.raises(Forbidden):
            cilogon_client.get_auth_info("mock_code")


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_allowed_idp(
    mock_get_jwt_claims_identity, app, monkeypatch, cilogon_client
):
    """
    Test that get_auth_info allows an IdP not listed in HIDE_IDPS, and stores the
    IdP the user actually logged in with in the session as `upstream_idp`, so that
    audit logs and metrics record idp=cilogon, fence_idp=<EntityID>, shib_idp=None.
    """
    import flask
    from fence.config import config

    monkeypatch.setitem(config, "HIDE_IDPS", ["urn:mace:incommon:osu.edu"])
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id", "idp": "urn:mace:incommon:uchicago.edu"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = cilogon_client.get_auth_info("mock_code")
        assert flask.session.get("upstream_idp") == "urn:mace:incommon:uchicago.edu"
        assert flask.session.get("shib_idp") is None

    assert auth_info == {"sub": "mock_user_id"}


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_missing_idp_claim_with_hide_idps(
    mock_get_jwt_claims_identity, app, monkeypatch, cilogon_client
):
    """
    Test that get_auth_info still logs the user in, with a warning, when HIDE_IDPS is
    set but CILogon did not return the `idp` claim (no `org.cilogon.userinfo` scope).
    """
    from fence.config import config

    monkeypatch.setitem(config, "HIDE_IDPS", ["urn:mace:incommon:osu.edu"])
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        auth_info = cilogon_client.get_auth_info("mock_code")

    assert auth_info == {"sub": "mock_user_id"}
    cilogon_client.logger.warning.assert_called_once()


def test_cilogon_login_hidden_idp_forbidden(app, client, monkeypatch):
    """
    Test that the CILogon login endpoint rejects an `idp` listed in HIDE_IDPS,
    even when the login URL was built by hand.
    """
    from fence.config import config

    monkeypatch.setitem(config, "HIDE_IDPS", ["urn:mace:incommon:osu.edu"])
    monkeypatch.setattr(app, "cilogon_client", MagicMock(), raising=False)

    r = client.get("/login/cilogon?idp=urn%3Amace%3Aincommon%3Aosu.edu")

    assert r.status_code == 403, r.data
    app.cilogon_client.get_auth_url.assert_not_called()


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_get_auth_info_does_not_record_hinted_or_stale_idp(
    mock_get_jwt_claims_identity, app, client, monkeypatch, cilogon_client
):
    """
    Test that when CILogon does not return the `idp` claim, the IdP recorded for the
    login is empty: not the `idphint` requested when the login started (the user may
    have picked another IdP on the CILogon page), and not values left in the session
    by an earlier login.
    """
    import flask
    from fence.config import config

    monkeypatch.setitem(config, "HIDE_IDPS", [])
    cilogon_client.session = MagicMock()
    cilogon_client.session.create_authorization_url.return_value = (
        "https://mock-auth-url.com",
        None,
    )
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context(
        "/login/cilogon?idp=urn%3Amace%3Aincommon%3Auchicago.edu"
    ):
        # left in the session by an earlier login through Fence multi-tenant/Shibboleth
        flask.session["upstream_idp"] = "shibboleth"
        flask.session["shib_idp"] = "urn:mace:incommon:osu.edu"
        with patch.object(
            cilogon_client,
            "get_value_from_discovery_doc",
            side_effect=lambda key, default: default,
        ):
            cilogon_client.get_auth_url()
            auth_info = cilogon_client.get_auth_info("mock_code")

        assert flask.session.get("upstream_idp") is None
        assert flask.session.get("shib_idp") is None

    assert auth_info == {"sub": "mock_user_id"}


@patch("fence.resources.openid.cilogon_oauth2.Oauth2ClientBase.get_jwt_claims_identity")
def test_cilogon_login_audit_fields(
    mock_get_jwt_claims_identity, app, monkeypatch, cilogon_client
):
    """
    Test that a CILogon login records idp=cilogon, upstream_idp=<EntityID from the
    `idp` claim> (registered as `fence_idp` by audit-service) and shib_idp=None in
    the audit log data, even if a stale `shib_idp` was left in the session.
    """
    import flask
    from fence.blueprints.login.base import prepare_login_log
    from fence.config import config

    monkeypatch.setitem(config, "HIDE_IDPS", [])
    mock_get_jwt_claims_identity.return_value = (
        {"sub": "mock_user_id", "idp": "urn:mace:incommon:uchicago.edu"},
        "mock_refresh_token",
        "mock_access_token",
    )

    with app.test_request_context("/login/cilogon/login"):
        flask.session["shib_idp"] = "urn:mace:incommon:osu.edu"
        cilogon_client.get_auth_info("mock_code")
        flask.g.user = MagicMock(username="test-user", id=1)
        prepare_login_log("cilogon")
        audit_data = flask.g.audit_data

    assert audit_data["idp"] == "cilogon"
    assert audit_data["upstream_idp"] == "urn:mace:incommon:uchicago.edu"
    assert audit_data["shib_idp"] is None
