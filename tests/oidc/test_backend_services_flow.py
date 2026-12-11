"""
End-to-end tests for the SMART Backend Services flow (``client_credentials``).

Unlike the unit tests in ``test_private_key_jwt.py``, these send real requests to
``POST /oauth2/token`` through the Flask test client, so they exercise client
authentication as wired into the app (``OIDCServer.init_app``), the scope
allowlist, and the issued access token.
"""

import base64
import json
import time
import uuid

import bcrypt
import jwt
import pytest
from authlib.jose import JsonWebKey
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fence import models
from fence.config import config
from fence.oidc.server import server

TOKEN_PATH = "/oauth2/token"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
REGISTERED_SCOPES = ["system/Patient.rs", "system/Observation.rs"]


def _token_url():
    return config["BASE_URL"].rstrip("/") + "/oauth2/token"


def _new_rsa_key():
    return rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )


def _private_pem(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_jwks(private_key, kid):
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    jwk = dict(JsonWebKey.import_key(pub_pem))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return {"keys": [jwk]}


def _decode_unverified(token):
    return jwt.decode(token, options={"verify_signature": False})


@pytest.fixture
def signing_key():
    return _new_rsa_key()


@pytest.fixture
def backend_client(db_session, signing_key):
    """A confidential client_credentials client with a secret and a registered JWKS."""
    client_id = "backend-services-test-client"
    secret = "s3cret-" + uuid.uuid4().hex
    db_session.add(
        models.Client(
            client_id=client_id,
            client_secret=bcrypt.hashpw(secret.encode(), bcrypt.gensalt()).decode(),
            allowed_scopes=REGISTERED_SCOPES,
            is_confidential=True,
            name="backend-services-test",
            description="",
            grant_types=["client_credentials"],
            _client_metadata=json.dumps(
                {"jwks": _public_jwks(signing_key, kid="test-key-1")}
            ),
        )
    )
    db_session.commit()
    return {"client_id": client_id, "client_secret": secret}


def _assertion(client_id, key, kid="test-key-1", aud=None, exp_in=300, iss=None):
    now = int(time.time())
    claims = {
        "iss": iss or client_id,
        "sub": client_id,
        "aud": aud or _token_url(),
        "iat": now,
        "exp": now + exp_in,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(
        claims, _private_pem(key), algorithm="RS256", headers={"kid": kid}
    )


def _post_assertion(client, client_id, assertion, scope="system/Patient.rs"):
    return client.post(
        TOKEN_PATH,
        data={
            "grant_type": "client_credentials",
            "scope": scope,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion,
        },
    )


# ---------------------------------------------------------------------------
# App wiring
# ---------------------------------------------------------------------------


def test_private_key_jwt_is_registered_on_the_live_authenticator(app):
    """init_app must not discard methods registered with register_client_auth_method."""
    assert "private_key_jwt" in server.authenticate_client._methods


# ---------------------------------------------------------------------------
# client_secret_basic
# ---------------------------------------------------------------------------


def _post_secret(client, creds, scope):
    basic = base64.b64encode(
        f"{creds['client_id']}:{creds['client_secret']}".encode()
    ).decode()
    return client.post(
        TOKEN_PATH,
        headers={"Authorization": f"Basic {basic}"},
        data={"grant_type": "client_credentials", "scope": scope},
    )


def test_system_only_request_gets_token_with_openid_added(client, backend_client):
    """No 'openid' is requested; the token still carries it so Arborist accepts it."""
    response = _post_secret(client, backend_client, "system/Patient.rs")
    assert response.status_code == 200, response.json
    claims = _decode_unverified(response.json["access_token"])
    assert "system/Patient.rs" in claims["scope"]
    assert "openid" in claims["scope"]
    assert claims["azp"] == backend_client["client_id"]
    assert "openid" in response.json["scope"].split()


def test_scope_not_registered_on_client_is_rejected(client, backend_client):
    response = _post_secret(client, backend_client, "system/Condition.rs")
    assert response.status_code == 400
    assert response.json["error"] == "invalid_scope"
    assert "access_token" not in response.json


def test_confidential_client_without_credentials_is_rejected_not_500(
    client, backend_client
):
    response = client.post(
        TOKEN_PATH,
        data={
            "grant_type": "client_credentials",
            "client_id": backend_client["client_id"],
            "scope": "system/Patient.rs",
        },
    )
    assert response.status_code in (400, 401), response.data


# ---------------------------------------------------------------------------
# private_key_jwt
# ---------------------------------------------------------------------------


def test_valid_signed_assertion_gets_token(client, backend_client, signing_key):
    assertion = _assertion(backend_client["client_id"], signing_key)
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code == 200, response.json
    claims = _decode_unverified(response.json["access_token"])
    assert claims["azp"] == backend_client["client_id"]
    assert "system/Patient.rs" in claims["scope"]
    assert "openid" in claims["scope"]


def test_assertion_signed_with_a_different_key_is_rejected(client, backend_client):
    assertion = _assertion(backend_client["client_id"], _new_rsa_key())
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code in (400, 401), response.data
    assert "access_token" not in (response.json or {})


def test_assertion_for_wrong_audience_is_rejected(client, backend_client, signing_key):
    assertion = _assertion(
        backend_client["client_id"], signing_key, aud="https://elsewhere.example/token"
    )
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code in (400, 401), response.data


def test_expired_assertion_is_rejected(client, backend_client, signing_key):
    assertion = _assertion(backend_client["client_id"], signing_key, exp_in=-3600)
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code in (400, 401), response.data


def test_assertion_with_iss_not_equal_sub_is_rejected(
    client, backend_client, signing_key
):
    assertion = _assertion(
        backend_client["client_id"], signing_key, iss="some-other-issuer"
    )
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code in (400, 401), response.data


def test_assertion_with_unknown_kid_is_rejected(client, backend_client, signing_key):
    assertion = _assertion(
        backend_client["client_id"], signing_key, kid="not-registered"
    )
    response = _post_assertion(client, backend_client["client_id"], assertion)
    assert response.status_code in (400, 401), response.data


def test_valid_assertion_still_cannot_obtain_unregistered_scope(
    client, backend_client, signing_key
):
    assertion = _assertion(backend_client["client_id"], signing_key)
    response = _post_assertion(
        client, backend_client["client_id"], assertion, scope="system/Condition.rs"
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_scope"


def test_wildcard_registered_scope_covers_specific_request(client, db_session):
    """A client registered with system/*.rs can request a specific system/ scope."""
    client_id = "wildcard-backend-client"
    secret = "s3cret-" + uuid.uuid4().hex
    db_session.add(
        models.Client(
            client_id=client_id,
            client_secret=bcrypt.hashpw(secret.encode(), bcrypt.gensalt()).decode(),
            allowed_scopes=["system/*.rs"],
            is_confidential=True,
            name="wildcard-backend",
            description="",
            grant_types=["client_credentials"],
        )
    )
    db_session.commit()
    creds = {"client_id": client_id, "client_secret": secret}

    ok = _post_secret(client, creds, "system/Observation.r")
    assert ok.status_code == 200, ok.json
    assert (
        "system/Observation.r" in _decode_unverified(ok.json["access_token"])["scope"]
    )

    wrong_prefix = _post_secret(client, creds, "user/Observation.rs")
    assert wrong_prefix.status_code == 400
    assert wrong_prefix.json["error"] == "invalid_scope"
