"""
Tests for ``fence.utils.validate_scopes``.

SMART scopes (``user/``, ``system/``, ``patient/``, ...) may be *registered* on a client
beyond ``CLIENT_ALLOWED_SCOPES`` (see ``EXTRA_ALLOWED_SCOPE_PREFIXES``), but a request
may only use scopes that were actually registered on that client.
"""

import pytest
from authlib.oauth2.rfc6749.errors import InvalidScopeError

from fence.models import Client
from fence.utils import _scope_is_covered, validate_scopes


def _client(*allowed_scopes):
    # grant type is irrelevant here; client_credentials avoids needing a user object
    return Client(
        client_id="test-client",
        allowed_scopes=list(allowed_scopes),
        grant_types=["client_credentials"],
    )


def test_smart_scope_registered_on_client_is_accepted():
    client = _client("openid", "user/Observation.rs")
    assert validate_scopes("openid user/Observation.rs", client) is True


def test_unregistered_user_scope_is_rejected():
    client = _client("openid")
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid user/Observation.rs", client)


def test_unregistered_system_scope_is_rejected():
    """Backend Services client must not obtain system/ scopes it was not registered with."""
    client = _client("openid")
    with pytest.raises(InvalidScopeError):
        validate_scopes("system/*.rs", client)


def test_system_scope_registered_on_client_is_accepted_without_openid():
    client = _client("system/*.rs")
    assert validate_scopes("system/*.rs", client) is True


def test_registered_scope_does_not_cover_a_different_resource_type():
    client = _client("openid", "user/Observation.rs")
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid user/Patient.rs", client)


def test_user_facing_smart_scope_without_openid_is_rejected():
    client = _client("openid", "user/Observation.rs")
    with pytest.raises(InvalidScopeError):
        validate_scopes("user/Observation.rs", client)


def test_non_smart_scopes_still_checked_against_client():
    client = _client("openid", "user")
    assert validate_scopes("openid user", client) is True
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid data", client)


# ---------------------------------------------------------------------------
# Registered wildcard / narrower scopes (SMART narrowing)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "requested, registered",
    [
        ("user/Observation.rs", "user/Observation.rs"),
        ("user/Observation.rs", "user/*.rs"),
        ("patient/Observation.rs", "patient/*.rs"),
        ("system/Patient.r", "system/*.rs"),
        ("user/Observation.s", "user/Observation.rs"),
        # granular filter requested, covered by the unfiltered registered scope
        (
            "patient/Condition.rs?category=http://snomed.info/sct|problem",
            "patient/*.rs",
        ),
        ("patient/Condition.rs?category=x", "patient/Condition.rs"),
        # a registered filtered scope covers exactly itself
        ("patient/Condition.rs?category=x", "patient/Condition.rs?category=x"),
        ("launch/patient", "launch/patient"),
    ],
)
def test_scope_is_covered(requested, registered):
    assert _scope_is_covered(requested, registered)


@pytest.mark.parametrize(
    "requested, registered",
    [
        # different prefix
        ("system/Patient.rs", "user/*.rs"),
        ("user/Patient.rs", "patient/*.rs"),
        # different resource
        ("user/Condition.rs", "user/Observation.rs"),
        # requested wildcard is wider than a specific registration
        ("user/*.rs", "user/Observation.rs"),
        # permissions wider than registered
        ("user/Observation.rs", "user/Observation.r"),
        ("user/Observation.cruds", "user/*.rs"),
        ("user/Observation.write", "user/*.rs"),
        # registered filtered scope does not cover the unfiltered or a different filter
        ("patient/Condition.rs", "patient/Condition.rs?category=x"),
        ("patient/Condition.rs?category=y", "patient/Condition.rs?category=x"),
        # non-resource scopes only match exactly
        ("launch", "launch/patient"),
        ("offline_access", "online_access"),
        ("data", "user/*.rs"),
    ],
)
def test_scope_is_not_covered(requested, registered):
    assert not _scope_is_covered(requested, registered)


def test_wildcard_registration_allows_specific_and_granular_requests():
    client = _client("openid", "fhirUser", "launch/patient", "patient/*.rs")
    scope = (
        "launch/patient openid fhirUser patient/Patient.rs "
        "patient/Condition.rs?category=http://snomed.info/sct|problem"
    )
    assert validate_scopes(scope, client) is True


def test_wildcard_of_one_prefix_does_not_grant_another():
    client = _client("openid", "user/*.rs")
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid system/Patient.rs", client)
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid patient/Patient.rs", client)


def test_unregistered_launch_scope_is_still_rejected_with_wildcards_registered():
    client = _client("openid", "patient/*.rs")
    with pytest.raises(InvalidScopeError):
        validate_scopes("openid launch/patient patient/Patient.rs", client)
