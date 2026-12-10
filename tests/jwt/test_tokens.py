import pytest
import random
import string
import jwt

from tests.utils import iat_and_exp

from fence.config import config
from fence.jwt.token import (
    generate_id_token,
    generate_signed_access_token,
    generate_signed_session_token,
)
from fence.jwt.errors import JWTSizeError


def test_passport_access_token(app, kid, rsa_private_key, test_user_a):
    """
    Test that generate_signed_access_token is a valid GA4GH Passport Access Token
    as specified: https://github.com/ga4gh/data-security/blob/master/AAI/AAIConnectProfile.md#ga4gh-jwt-format

    The scopes argument is ["openid", "user", "ga4gh_passport_v1"] because there is currently no fixture for scopes in /tests/conftest.py,
    but default_claims() in /tests/utils/__init__.py sets aud = ["openid", "user"].
    """
    _, exp = iat_and_exp()
    jwt_token = generate_signed_access_token(
        kid,
        rsa_private_key,
        exp,
        ["openid", "user", "ga4gh_passport_v1"],
        user=test_user_a,
        client_id="client_a",
    )
    payload = jwt.decode(
        jwt_token.token, options={"verify_signature": False}, algorithms=["RS256"]
    )
    # assert required fields exist
    assert payload["iss"] is not None or ""
    assert payload["sub"] is not None or ""
    assert payload["iat"] is not None
    assert payload["exp"] == payload["iat"] + exp
    assert payload["scope"] == ["openid", "user", "ga4gh_passport_v1"]
    assert isinstance(payload["aud"], list)
    # assert client_id in audiences
    assert "client_a" in payload["aud"]


@pytest.mark.parametrize("task_token_type", [None, "test_task_token"])
def test_task_token_access_token(
    app, kid, rsa_private_key, test_user_a, task_token_type
):
    """
    Test that generate_signed_access_token has a context field with
    task_token_type when task_token_type is provided and no field when task_token_type is not provided.
    """
    _, exp = iat_and_exp()
    jwt_token = generate_signed_access_token(
        kid,
        rsa_private_key,
        exp,
        ["openid", "user"],
        user=test_user_a,
        task_token_type=task_token_type,
    )
    payload = jwt.decode(
        jwt_token.token, options={"verify_signature": False}, algorithms=["RS256"]
    )

    # assert task_token_type in context
    assert "context" in payload

    if task_token_type is None:
        # assert task_token_type is not in context
        assert (
            "task_token_type" not in payload["context"]
        ), f"Expected task_token_type not to be present, but got {payload['context']['task_token_type']}"
    else:
        # assert task_token_type is in context and matches the provided value
        assert "task_token_type" in payload["context"]
        assert (
            payload["context"]["task_token_type"] == task_token_type
        ), f"Expected task_token_type '{task_token_type}', but got {payload['context']['task_token_type']}"


class TestScopeExtraClaimsAccessToken:
    class _FakeTag:
        def __init__(self, key, value):
            self.key = key
            self.value = value

    class _FakeUser:
        id = 42
        username = "test"
        is_admin = False
        google_proxy_group_id = None
        tags = []

    def _make_user(self, tags):
        u = self._FakeUser()
        u.tags = [self._FakeTag(k, v) for k, v in tags.items()]
        return u

    def test_context_patient_written_when_launch_patient_in_scopes(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setitem(
            config,
            "SCOPE_EXTRA_CLAIMS",
            {
                "launch/patient": {
                    "claim": "context.patient",
                    "user_tag": "fhir_patient_id",
                }
            },
        )
        _, exp = iat_and_exp()
        result = generate_signed_access_token(
            kid,
            rsa_private_key,
            exp,
            ["openid", "launch/patient"],
            user=self._make_user({"fhir_patient_id": "85"}),
        )
        payload = jwt.decode(
            result.token, options={"verify_signature": False}, algorithms=["RS256"]
        )
        assert payload["context"]["patient"] == "85"

    def test_context_patient_absent_when_scope_not_requested(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setitem(
            config,
            "SCOPE_EXTRA_CLAIMS",
            {
                "launch/patient": {
                    "claim": "context.patient",
                    "user_tag": "fhir_patient_id",
                }
            },
        )
        _, exp = iat_and_exp()
        result = generate_signed_access_token(
            kid,
            rsa_private_key,
            exp,
            ["openid"],
            user=self._make_user({"fhir_patient_id": "85"}),
        )
        payload = jwt.decode(
            result.token, options={"verify_signature": False}, algorithms=["RS256"]
        )
        assert "patient" not in payload["context"]

    def test_context_patient_absent_when_tag_missing(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setitem(
            config,
            "SCOPE_EXTRA_CLAIMS",
            {
                "launch/patient": {
                    "claim": "context.patient",
                    "user_tag": "fhir_patient_id",
                }
            },
        )
        _, exp = iat_and_exp()
        result = generate_signed_access_token(
            kid,
            rsa_private_key,
            exp,
            ["openid", "launch/patient"],
            user=self._make_user({}),
        )
        payload = jwt.decode(
            result.token, options={"verify_signature": False}, algorithms=["RS256"]
        )
        assert "patient" not in payload["context"]

    def test_entries_without_claim_key_are_skipped(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setitem(
            config,
            "SCOPE_EXTRA_CLAIMS",
            {
                "fhirUser": {
                    "base_url_env": "FHIR_BASE_URL",
                    "user_tag": "fhir_user_id",
                }
            },
        )
        _, exp = iat_and_exp()
        result = generate_signed_access_token(
            kid,
            rsa_private_key,
            exp,
            ["openid", "fhirUser"],
            user=self._make_user({"fhir_user_id": "Practitioner/abc"}),
        )
        payload = jwt.decode(
            result.token, options={"verify_signature": False}, algorithms=["RS256"]
        )
        assert "fhirUser" not in payload


class TestScopeExtraClaimsIdTokenFhirUser:
    class _FakeTag:
        def __init__(self, key, value):
            self.key = key
            self.value = value

    class _FakeUser:
        id = 42
        username = "test"
        is_admin = False
        email = None
        display_name = None
        phone_number = None
        google_proxy_group_id = None
        tags = []

    def _id_token_payload(self, kid, key, tags):
        user = self._FakeUser()
        user.tags = [self._FakeTag(k, v) for k, v in tags.items()]
        token = generate_id_token(
            user,
            3600,
            "client",
            scopes=["openid", "fhirUser"],
            include_project_access=False,
        )
        return token

    def _cfg(self, **entry):
        return {"fhirUser": {"user_tag": "fhir_user_id", **entry}}

    def test_literal_base_url(self, app, kid, rsa_private_key, monkeypatch):
        monkeypatch.setitem(
            config, "SCOPE_EXTRA_CLAIMS", self._cfg(base_url="https://x.org/fhir/")
        )
        claims = self._id_token_payload(
            kid, rsa_private_key, {"fhir_user_id": "Patient/1"}
        )
        assert claims["fhirUser"] == "https://x.org/fhir/Patient/1"

    def test_base_url_env_still_works(self, app, kid, rsa_private_key, monkeypatch):
        monkeypatch.setenv("TEST_FHIR_BASE_URL", "https://env.org/fhir")
        monkeypatch.setitem(
            config, "SCOPE_EXTRA_CLAIMS", self._cfg(base_url_env="TEST_FHIR_BASE_URL")
        )
        claims = self._id_token_payload(
            kid, rsa_private_key, {"fhir_user_id": "Patient/1"}
        )
        assert claims["fhirUser"] == "https://env.org/fhir/Patient/1"

    def test_literal_base_url_takes_precedence_over_env(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setenv("TEST_FHIR_BASE_URL", "https://env.org/fhir")
        monkeypatch.setitem(
            config,
            "SCOPE_EXTRA_CLAIMS",
            self._cfg(
                base_url="https://lit.org/fhir", base_url_env="TEST_FHIR_BASE_URL"
            ),
        )
        claims = self._id_token_payload(
            kid, rsa_private_key, {"fhir_user_id": "Patient/1"}
        )
        assert claims["fhirUser"] == "https://lit.org/fhir/Patient/1"

    def test_claim_absent_without_any_base_url(
        self, app, kid, rsa_private_key, monkeypatch
    ):
        monkeypatch.setitem(config, "SCOPE_EXTRA_CLAIMS", self._cfg())
        claims = self._id_token_payload(
            kid, rsa_private_key, {"fhir_user_id": "Patient/1"}
        )
        assert "fhirUser" not in claims
