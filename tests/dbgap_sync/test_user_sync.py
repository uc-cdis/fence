import os
import pytest
import collections

import asyncio
from unittest.mock import MagicMock, patch, call
import mock
import time

from gen3authz.client.arborist.errors import ArboristError

from fence import models
from fence.resources.google.access_utils import GoogleUpdateException
from fence.config import config
from fence.job.access_token_updater import TokenAndAuthUpdater
from fence.utils import DEFAULT_BACKOFF_SETTINGS

from tests.dbgap_sync.conftest import (
    get_test_encoded_decoded_visa_and_exp,
    fake_ras_login,
)
from tests.conftest import get_subjects_to_passports
from fence.models import User
from fence.sync.sync_users import UserYAML


def _fake_arborist_with_provider_semantics(direct, group_policies):
    """
    Return a MagicMock Arborist client that follows Arborist's rules for a client
    using the `user-sync` authz provider:
    - `get_user` lists direct, group and built-in group policies together.
    - `revoke_user_policy` and `revoke_all_policies_for_user` only remove direct
      grants made by `user-sync`. Revoking a policy granted through a group fails
      with 400, and one granted by another provider fails with 401.

    Args:
        direct (dict): policy -> authz provider, for the user's direct grants.
            Updated in place as the client grants and revokes.
        group_policies (set): policies the user gets through groups
    """
    client = MagicMock()
    client.get_user.side_effect = lambda username: {
        "policies": [{"policy": p} for p in set(direct) | group_policies]
    }

    def revoke_user_policy(username, policy, raise_on_error=False):
        if direct.get(policy) == "user-sync":
            del direct[policy]
            return True
        code = 400 if policy not in direct else 401
        if raise_on_error:
            raise ArboristError(f"could not revoke policy `{policy}`", code)
        return None

    def revoke_all_policies_for_user(username):
        for policy, provider in list(direct.items()):
            if provider == "user-sync":
                del direct[policy]
        return True

    def grant_bulk_user_policy(username, policies, expires=None):
        for policy in policies:
            direct[policy] = "user-sync"
        return 204

    client.revoke_user_policy.side_effect = revoke_user_policy
    client.revoke_all_policies_for_user.side_effect = revoke_all_policies_for_user
    client.grant_bulk_user_policy.side_effect = grant_bulk_user_policy
    return client


def equal_project_access(d1, d2):
    """
    Check whether d1 and d2 are equal regardless of the order of list values.

    Args:
        d1, d2 (dict): { project1: [permission1, permission2], project2:...}

    Returns:
        boolean: True if d1 and d2 contain the same set of permissions for
        each project, False otherwise
    """
    try:
        assert len(d1.keys()) == len(d2.keys())
        for project, permissions in d1.items():
            assert project in d2
            assert sorted(permissions) == sorted(d2[project])
    except AssertionError:
        return False
    return True


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_missing_file(syncer, monkeypatch, db_session):
    """
    Test that if the YAML file doesn't exist then the syncer doesn't do
    anything with the arborist client
    """
    monkeypatch.setattr(syncer, "sync_from_local_yaml_file", "this-file-is-not-real")
    with pytest.raises(FileNotFoundError):
        syncer.sync()
    syncer.arborist_client.create_resource.assert_not_called()
    syncer.arborist_client.create_role.assert_not_called()
    syncer.arborist_client.create_policy.assert_not_called()


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_incorrect_user_yaml_file(syncer, monkeypatch, db_session):
    """
    Test that if the YAML file doesn't exist then the syncer doesn't do
    anything with the arborist client
    """
    path = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "data/yaml/incorrect_user.yaml"
    )
    monkeypatch.setattr(syncer, "sync_from_local_yaml_file", path)
    with pytest.raises(AssertionError):
        syncer.sync()
    syncer.arborist_client.create_resource.assert_not_called()
    syncer.arborist_client.create_role.assert_not_called()
    syncer.arborist_client.create_policy.assert_not_called()


@pytest.mark.parametrize("allow_non_dbgap_whitelist", [False, True])
@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
@pytest.mark.parametrize("parse_consent_code_config", [False, True])
@pytest.mark.parametrize("parent_to_child_studies_mapping", [False, True])
def test_sync(
    syncer,
    db_session,
    allow_non_dbgap_whitelist,
    storage_client,
    parse_consent_code_config,
    parent_to_child_studies_mapping,
    monkeypatch,
):
    # patch the sync to use the parameterized config value
    for dbgap_config in syncer.dbGaP:
        monkeypatch.setitem(
            dbgap_config, "parse_consent_code", parse_consent_code_config
        )
    monkeypatch.setitem(
        syncer.dbGaP[2], "allow_non_dbGaP_whitelist", allow_non_dbgap_whitelist
    )

    if parent_to_child_studies_mapping:
        mapping = {
            "phs001179": ["phs000179", "phs000178"],
        }
        monkeypatch.setitem(
            syncer.dbGaP[0],
            "parent_to_child_studies_mapping",
            mapping,
        )
        monkeypatch.setattr(syncer, "parent_to_child_studies_mapping", mapping)

    syncer.sync()

    users = db_session.query(models.User).all()

    # 5 from user.yaml, 6 from fake dbgap SFTP
    assert len(users) == 11

    if parse_consent_code_config:
        if allow_non_dbgap_whitelist:
            user = models.query_for_user(session=db_session, username="TESTUSERD")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000179.c1": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="TESTUSERB")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000179.c1": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="USERC")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000178.c2": ["read", "read-storage"],
                    "phs000178.c999": ["read", "read-storage"],
                    "phs000179.c1": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                    "test_common_exchange_area": ["read-storage", "read"],
                },
            )
        else:
            user = models.query_for_user(session=db_session, username="USERC")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000178.c2": ["read", "read-storage"],
                    "phs000178.c999": ["read", "read-storage"],
                    "phs000179.c1": ["read", "read-storage"],
                    "test_common_exchange_area": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="USERF")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000178.c2": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="TESTUSERB")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000179.c1": ["read", "read-storage"],
                    "phs000178.c1": ["read", "read-storage"],
                },
            )
            if parent_to_child_studies_mapping:
                user = models.query_for_user(
                    session=db_session, username="TESTPARENTAUTHZ"
                )
                assert equal_project_access(
                    user.project_access,
                    {
                        "phs000178.c1": ["read", "read-storage"],
                        "phs000179.c1": ["read", "read-storage"],
                        "phs001179.c1": ["read", "read-storage"],
                    },
                )
                user = models.query_for_user(
                    session=db_session, username="TESTPARENTAUTHZ999"
                )
                assert equal_project_access(
                    user.project_access,
                    {
                        "phs000178.c1": ["read", "read-storage"],
                        "phs000178.c2": ["read", "read-storage"],
                        "phs000178.c999": ["read", "read-storage"],
                        "phs000179.c1": ["read", "read-storage"],
                        "phs000179.c999": ["read", "read-storage"],
                        "phs001179.c999": ["read", "read-storage"],
                        "phs001179.c1": ["read", "read-storage"],
                    },
                )
    else:
        if allow_non_dbgap_whitelist:
            user = models.query_for_user(session=db_session, username="TESTUSERD")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000179": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="TESTUSERB")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178": ["read", "read-storage"],
                    "phs000179": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                    "TCGA-PCAWG": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="USERC")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178": ["read", "read-storage"],
                    "phs000178": ["read", "read-storage"],
                    "phs000178": ["read", "read-storage"],
                    "phs000179": ["read", "read-storage"],
                    "TCGA-PCAWG": ["read", "read-storage"],
                    "PROJECT-12345": ["read", "read-storage"],
                },
            )
        else:
            user = models.query_for_user(session=db_session, username="USERC")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178": ["read", "read-storage"],
                    "TCGA-PCAWG": ["read", "read-storage"],
                    "phs000179": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="USERF")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178": ["read", "read-storage"],
                    "TCGA-PCAWG": ["read", "read-storage"],
                },
            )

            user = models.query_for_user(session=db_session, username="TESTUSERB")
            assert equal_project_access(
                user.project_access,
                {
                    "phs000178": ["read", "read-storage"],
                    "TCGA-PCAWG": ["read", "read-storage"],
                    "phs000179": ["read", "read-storage"],
                },
            )
            if parent_to_child_studies_mapping:
                user = models.query_for_user(
                    session=db_session, username="TESTPARENTAUTHZ"
                )
                assert equal_project_access(
                    user.project_access,
                    {
                        "phs000178": ["read", "read-storage"],
                        "phs000179": ["read", "read-storage"],
                        "phs001179": ["read", "read-storage"],
                    },
                )
                user = models.query_for_user(
                    session=db_session, username="TESTPARENTAUTHZ999"
                )
                assert equal_project_access(
                    user.project_access,
                    {
                        "phs000178": ["read", "read-storage"],
                        "phs000179": ["read", "read-storage"],
                        "phs001179": ["read", "read-storage"],
                    },
                )

    user = models.query_for_user(session=db_session, username="TESTUSERD")
    assert user.display_name == "USER D"
    assert user.phone_number == "123-456-789"

    user = models.query_for_user(session=db_session, username="test_user1@gmail.com")
    user_access = db_session.query(models.AccessPrivilege).filter_by(user=user).all()
    assert set(user_access[0].privilege) == {
        "create",
        "read",
        "update",
        "delete",
        "upload",
    }
    assert len(user_access) == 1

    user = models.query_for_user(session=db_session, username="deleted_user@gmail.com")
    assert not user


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize("enable_common_exchange_area", [False, True])
@pytest.mark.parametrize("parse_consent_code_config", [False, True])
def test_dbgap_consent_codes(
    syncer,
    db_session,
    storage_client,
    enable_common_exchange_area,
    parse_consent_code_config,
    monkeypatch,
):
    # patch the sync to use the parameterized value for whether or not to parse exchange
    # area data

    # we moved to support multiple dbgap sftp servers, the config file has a list of dbgap
    # for local file dir, we only use the parameters from first dbgap config
    # hence only those are mocked here
    monkeypatch.setitem(
        syncer.dbGaP[0],
        "enable_common_exchange_area_access",
        enable_common_exchange_area,
    )
    for dbgap_config in syncer.dbGaP:
        monkeypatch.setitem(
            dbgap_config, "parse_consent_code", parse_consent_code_config
        )

    monkeypatch.setattr(syncer, "project_mapping", {})

    syncer.sync()

    user = models.query_for_user(session=db_session, username="USERC")
    if parse_consent_code_config:
        if enable_common_exchange_area:
            # b/c user has c999, ensure they have access to all consents, study-specific
            # exchange area (via .c999) and the common exchange area configured
            assert equal_project_access(
                user.project_access,
                {
                    "phs000179.c1": ["read", "read-storage"],
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000178.c2": ["read", "read-storage"],
                    "phs000178.c999": ["read", "read-storage"],
                    # should additionally include the study-specific exchange area access and
                    # access to the common exchange area
                    "test_common_exchange_area": ["read", "read-storage"],
                },
            )
        else:
            # b/c user has c999 but common exchange area is disabled, ensure they have
            # access to all consents, study-specific exchange area (via .c999)
            assert equal_project_access(
                user.project_access,
                {
                    "phs000179.c1": ["read", "read-storage"],
                    # c999 gives access to all consents
                    "phs000178.c1": ["read", "read-storage"],
                    "phs000178.c2": ["read", "read-storage"],
                    "phs000178.c999": ["read", "read-storage"],
                },
            )
    else:
        # with consent code parsing off, ensure users have access to just phsids
        assert equal_project_access(
            user.project_access,
            {
                "phs000178": ["read", "read-storage"],
                "phs000179": ["read", "read-storage"],
            },
        )

    user = models.query_for_user(session=db_session, username="USERF")
    if parse_consent_code_config:
        assert equal_project_access(
            user.project_access,
            {
                "phs000178.c1": ["read", "read-storage"],
                "phs000178.c2": ["read", "read-storage"],
            },
        )
    else:
        assert equal_project_access(
            user.project_access,
            {
                "phs000178": ["read", "read-storage"],
            },
        )

    user = models.query_for_user(session=db_session, username="TESTUSERB")
    if parse_consent_code_config:
        assert equal_project_access(
            user.project_access,
            {
                "phs000178.c1": ["read", "read-storage"],
                "phs000179.c1": ["read", "read-storage"],
            },
        )
    else:
        assert equal_project_access(
            user.project_access,
            {
                "phs000178": ["read", "read-storage"],
                "phs000179": ["read", "read-storage"],
            },
        )

    user = models.query_for_user(session=db_session, username="TESTUSERD")
    if parse_consent_code_config:
        assert equal_project_access(
            user.project_access,
            {
                "phs000179.c1": ["read", "read-storage"],
            },
        )
    else:
        assert equal_project_access(
            user.project_access,
            {
                "phs000179": ["read", "read-storage"],
            },
        )

    resource_to_parent_paths = collections.defaultdict(list)
    for call in syncer._create_arborist_resources.call_args_list:
        args, kwargs = call
        full_paths = args[0]
        for full_path in full_paths:
            resource_begin = full_path.rfind("/") + 1
            parent_path = full_path[:resource_begin]
            resource = full_path[resource_begin:]
            resource_to_parent_paths[resource].append(parent_path)

    if parse_consent_code_config:
        if enable_common_exchange_area:
            # b/c user has c999, ensure they have access to all consents, study-specific
            # exchange area (via .c999) and the common exchange area configured
            assert "phs000178.c999" in resource_to_parent_paths
            assert resource_to_parent_paths["phs000178.c999"] == ["/orgA/programs/"]

            assert "test_common_exchange_area" in resource_to_parent_paths
            assert resource_to_parent_paths["test_common_exchange_area"] == [
                "/dbgap/programs/"
            ]

        assert "phs000178.c1" in resource_to_parent_paths
        assert resource_to_parent_paths["phs000178.c1"] == ["/orgA/programs/"]

        # NOTE: this study+consent is configured to have multiple names in the dbgap config
        assert "phs000178.c2" in resource_to_parent_paths
        assert resource_to_parent_paths["phs000178.c2"] == [
            "/orgA/programs/",
            "/orgB/programs/",
            "/programs/",
        ]

        assert "phs000178.c999" in resource_to_parent_paths
        assert resource_to_parent_paths["phs000178.c999"] == ["/orgA/programs/"]

        assert "phs000179.c1" in resource_to_parent_paths
        assert resource_to_parent_paths["phs000179.c1"] == ["/orgA/programs/"]
    else:
        assert "phs000178" in resource_to_parent_paths
        # NOTE: this study is configured to have multiple names in the dbgap config
        assert resource_to_parent_paths["phs000178"] == [
            "/orgA/programs/",
            "/orgB/programs/",
            "/programs/",
        ]

        assert "phs000179" in resource_to_parent_paths
        assert resource_to_parent_paths["phs000179"] == ["/orgA/programs/"]


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_with_google_errors(syncer, monkeypatch):
    """
    Verifies that errors from the bulk_update_google_groups method, specifically ones relating to Google APIs, do not
    prevent arborist updates from occuring.
    """
    monkeypatch.setitem(config, "GOOGLE_BULK_UPDATES", True)
    syncer._update_arborist = MagicMock()
    syncer._update_authz_in_arborist = MagicMock()

    with patch(
        "fence.sync.sync_users.update_google_groups_for_users"
    ) as mock_bulk_update:
        mock_bulk_update.side_effect = GoogleUpdateException("Something's Wrong!")
        with pytest.raises(GoogleUpdateException):
            syncer.sync()

    syncer._update_arborist.assert_called()
    syncer._update_authz_in_arborist.assert_called()


@patch("fence.sync.sync_users.paramiko.SSHClient")
@patch("os.makedirs")
@patch("os.path.exists", return_value=False)
@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_with_sftp_connection_errors(
    mock_path, mock_makedir, mock_ssh_client, syncer, monkeypatch
):
    """
    Verifies that when there is an sftp connection error connection, that the connection is retried the max amount of
    tries as configured by DEFAULT_BACKOFF_SETTINGS
    """
    monkeypatch.setattr(syncer, "is_sync_from_dbgap_server", True)
    mock_ssh_client.return_value.__enter__.return_value.connect.side_effect = Exception(
        "Authentication timed out"
    )
    # usersync System Exits if any exception is raised during download.
    with pytest.raises(SystemExit):
        syncer.sync()
    assert (
        mock_ssh_client.return_value.__enter__.return_value.connect.call_count
        == DEFAULT_BACKOFF_SETTINGS["max_tries"]
    )


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_from_files(syncer, db_session, storage_client):
    sess = db_session
    phsids = {
        "userA": {
            "phs000178": {"read", "read-storage"},
            "phs000179": {"read", "read-storage", "write-storage"},
        },
        "userB": {"phs000179": {"read", "read-storage", "write-storage"}},
    }
    userinfo = {
        "userA": {"email": "a@b", "tags": {}},
        "userB": {"email": "a@b", "tags": {}},
    }

    syncer.sync_to_db_and_storage_backend(phsids, userinfo, sess)

    u = models.query_for_user(session=db_session, username="userB")
    assert equal_project_access(
        u.project_access, {"phs000179": ["read", "read-storage", "write-storage"]}
    )


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_revoke(syncer, db_session, storage_client):
    phsids = {
        "userA": {
            "phs000178": {"read", "read-storage"},
            "phs000179": {"read", "read-storage", "write-storage"},
        },
        "userB": {"phs000179": {"read", "read-storage", "write-storage"}},
    }
    userinfo = {
        "userA": {"email": "a@b", "tags": {}},
        "userB": {"email": "a@b", "tags": {}},
    }

    phsids2 = {"userA": {"phs000179": {"read", "read-storage", "write-storage"}}}

    syncer.sync_to_db_and_storage_backend(phsids, userinfo, db_session)
    syncer.sync_to_db_and_storage_backend(phsids2, userinfo, db_session)

    user_B = models.query_for_user(session=db_session, username="userB")

    n_access_privilege = (
        db_session.query(models.AccessPrivilege).filter_by(user_id=user_B.id).count()
    )
    if n_access_privilege:
        raise AssertionError()


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_two_phsids_dict(syncer, db_session, storage_client):

    phsids1 = {
        "userA": {
            "phs000178": {"read", "read-storage"},
            "phs000179": {"read", "read-storage", "write-storage"},
        },
        "userB": {"phs000179": {"read", "read-storage", "write-storage"}},
    }

    phsids2 = {"userA": {"phs000180": {"read", "read-storage", "write-storage"}}}

    syncer.sync_two_phsids_dict(phsids1, phsids2)

    assert phsids2 == {
        "userB": {"phs000179": set(["read", "read-storage", "write-storage"])},
        "userA": {
            "phs000178": set(["read", "read-storage"]),
            "phs000179": set(["read", "read-storage", "write-storage"]),
            "phs000180": set(["write-storage", "read", "read-storage"]),
        },
    }


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_two_phsids_dict_combine(syncer, db_session, storage_client):
    phsids1 = {
        "userA": {
            "phs000178": {"read", "read-storage"},
            "phs000179": {"write-storage"},
        },
        "userB": {"phs000179": {"read", "read-storage", "write-storage"}},
    }

    phsids2 = {"userA": {"phs000179": {"read", "read-storage"}}}

    syncer.sync_two_phsids_dict(phsids1, phsids2)

    assert phsids2 == {
        "userB": {"phs000179": set(["read", "read-storage", "write-storage"])},
        "userA": {
            "phs000178": set(["read", "read-storage"]),
            "phs000179": set(["read", "read-storage", "write-storage"]),
        },
    }


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_two_user_info(syncer, db_session, storage_client):
    userinfo1 = {
        "userA": {
            "email": "a@email",
            "display_name": "user A",
            "phone_numer": "123-456-789",
            "role": "user",
        },
        "userB": {
            "email": "b@email",
            "display_name": "user B",
            "phone_numer": "232-456-789",
            "role": "admin",
        },
    }

    userinfo2 = {
        "userC": {
            "email": "c@email",
            "display_name": "user C",
            "phone_numer": "232-456-123",
            "role": "admin",
        }
    }
    syncer.sync_two_user_info_dict(userinfo1, userinfo2)

    assert userinfo2 == {
        "userA": {
            "email": "a@email",
            "display_name": "user A",
            "phone_numer": "123-456-789",
            "role": "user",
        },
        "userB": {
            "email": "b@email",
            "display_name": "user B",
            "phone_numer": "232-456-789",
            "role": "admin",
        },
        "userC": {
            "email": "c@email",
            "display_name": "user C",
            "phone_numer": "232-456-123",
            "role": "admin",
        },
    }

    userinfo2 = {
        "userA": {
            "email": "c@email",
            "display_name": "user C",
            "phone_numer": "232-456-123",
        }
    }

    syncer.sync_two_user_info_dict(userinfo1, userinfo2)

    assert userinfo2 == {
        "userA": {
            "email": "a@email",
            "display_name": "user A",
            "phone_numer": "123-456-789",
            "role": "user",
        },
        "userB": {
            "email": "b@email",
            "display_name": "user B",
            "phone_numer": "232-456-789",
            "role": "admin",
        },
    }
    userinfo2 = {
        "userA": {
            "email": "c@email",
            "display_name": "user C",
            "phone_numer": "232-456-123",
        }
    }

    syncer.sync_two_user_info_dict(userinfo2, userinfo1)
    assert userinfo1 == {
        "userA": {
            "email": "c@email",
            "display_name": "user C",
            "phone_numer": "232-456-123",
        },
        "userB": {
            "email": "b@email",
            "display_name": "user B",
            "phone_numer": "232-456-789",
            "role": "admin",
        },
    }


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_update_arborist(syncer, db_session):
    """
    Check that the ``syncer.arborist_client`` (which is a ``MagicMock``) is
    called appropriately. Also test that the policies for users are created in
    the database correctly, and registered to the User models.
    """
    syncer.sync()

    # These projects and permissions are collected from the syncer fixture. In
    # future should refactor to make project mapping its own fixture and not
    # duplicate in the tests here.

    # one project is configured to point to two different arborist resource
    # parent paths (/orgA/ and /orgB/ and /)
    projects_with_mult_namespaces = ["phs000178.c2"]
    expect_resources = [
        "phs000179.c1",
        "phs000178.c1",
        "phs000178.c2",
        "phs000178.c999",
        "data_file",  # comes from user.yaml file
    ]

    resource_to_parent_paths = collections.defaultdict(list)
    for call in syncer.arborist_client.update_resource.call_args_list:
        args, kwargs = call
        parent_path = args[0]
        resource = args[1].get("name")
        resource_to_parent_paths.setdefault(resource, []).append(parent_path)
    # usersync updates dbgap projects at once using _create_arborist_resources
    # as opposed to individually with gen3authz's update_resource
    for call in syncer._create_arborist_resources.call_args_list:
        args, kwargs = call
        full_paths = args[0]
        for full_path in full_paths:
            resource_begin = full_path.rfind("/") + 1
            parent_path = full_path[:resource_begin]
            resource = full_path[resource_begin:]
            resource_to_parent_paths[resource].append(parent_path)

    for resource in expect_resources:
        assert resource in list(resource_to_parent_paths.keys())
        if resource == "data_file":
            assert resource_to_parent_paths[resource] == ["/"]
        elif resource in projects_with_mult_namespaces:
            assert resource_to_parent_paths[resource] == [
                "/orgA/programs/",
                "/orgB/programs/",
                "/programs/",
            ]
        else:
            # configured default org path is OrgA
            assert resource_to_parent_paths[resource] == ["/orgA/programs/"]

    # Same with roles
    permissions = ["delete", "update", "upload", "create", "read", "read-storage"]
    expect_roles = [
        {
            "id": permission,
            "permissions": [
                {"id": permission, "action": {"method": permission, "service": "*"}}
            ],
        }
        for permission in permissions
    ]
    for role in expect_roles:
        syncer.arborist_client.create_role.assert_any_call(role)


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_merge_dbgap_servers(syncer, monkeypatch, db_session):
    """
    Test _merge_multiple_dbgap_sftp() is called when sync from dbgap server is true
    """
    monkeypatch.setattr(syncer, "is_sync_from_dbgap_server", True)

    def mock_merge(dbgap_servers, sess):
        return {}, {}

    syncer._merge_multiple_dbgap_sftp = MagicMock(side_effect=mock_merge)
    syncer._process_dbgap_files = MagicMock(side_effect=mock_merge)

    syncer.sync()
    syncer._merge_multiple_dbgap_sftp.assert_called_once_with(syncer.dbGaP, db_session)


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_process_additional_dbgap_servers(syncer, monkeypatch, db_session):
    """
    Test that if there are additional dbgap servers,
    then process_dbgap_files() is called x times where x is # of dbgap servers
    """
    monkeypatch.setattr(syncer, "is_sync_from_dbgap_server", True)

    def mock_merge(dbgap_servers, sess):
        return {}, {}

    syncer._process_dbgap_files = MagicMock(side_effect=mock_merge)

    syncer.sync()

    # this function will be called once for each sftp server
    # the test config file has 3 dbgap sftp servers
    assert syncer._process_dbgap_files.call_count == 3


def setup_ras_sync_testing(
    mock_discovery,
    mock_get_token,
    db_session,
    rsa_private_key,
    kid,
    mock_userinfo,
    mock_arborist_requests,
):
    """
    BEGIN Setup
    - make sure no app context
    - setup mock RAS responses for various users
        - setup fake access tokens
        - make userinfo respond with passport and visas (some valid, some expired, some invalid)
    """
    setup_info = {}

    mock_arborist_requests({"arborist/user/TESTUSERB": {"PATCH": (None, 204)}})
    mock_arborist_requests(
        {"arborist/user/test_user1@gmail.com": {"PATCH": (None, 204)}}
    )
    mock_arborist_requests({"arborist/user/TESTUSERD": {"PATCH": (None, 204)}})
    mock_arborist_requests({"arborist/user/USERF": {"PATCH": (None, 204)}})

    mock_discovery.return_value = "https://ras/token_endpoint"

    def get_token_response_for_user(*args, **kwargs):
        token_response = {
            "access_token": f"{args[0].username}",
            "id_token": f"{args[0].username}-id12345abcdef",
            "refresh_token": f"{args[0].username}-refresh12345abcdefg",
        }
        return token_response

    mock_get_token.side_effect = get_token_response_for_user

    usernames_to_ras_subjects = {
        "TESTUSERB": "sub-TESTUSERB-1234",
        "test_user1@gmail.com": "sub-test_user1@gmail.com-1234",
        "TESTUSERD": "sub-TESTUSERD-1234",
        "USERF": "sub-USERF-1234",
    }

    setup_info["usernames_to_ras_subjects"] = usernames_to_ras_subjects

    subjects_to_encoded_visas = {
        usernames_to_ras_subjects["TESTUSERB"]: [
            get_test_encoded_decoded_visa_and_exp(
                db_session,
                "TESTUSERB",
                rsa_private_key,
                kid,
                sub=usernames_to_ras_subjects["TESTUSERB"],
            )[0]
        ],
        usernames_to_ras_subjects["test_user1@gmail.com"]: [
            get_test_encoded_decoded_visa_and_exp(
                db_session,
                "test_user1@gmail.com",
                rsa_private_key,
                kid,
                expires=1,
                sub=usernames_to_ras_subjects["test_user1@gmail.com"],
            )[0]
        ],
        # note: get_test_encoded_decoded_visa_and_exp makes the visas for the next 2 users completely invalid
        usernames_to_ras_subjects["TESTUSERD"]: [
            get_test_encoded_decoded_visa_and_exp(
                db_session,
                "TESTUSERD",
                rsa_private_key,
                kid,
                sub=usernames_to_ras_subjects["TESTUSERD"],
                make_invalid=True,
            )[0]
        ],
        usernames_to_ras_subjects["USERF"]: [
            get_test_encoded_decoded_visa_and_exp(
                db_session,
                "USERF",
                rsa_private_key,
                kid,
                sub=usernames_to_ras_subjects["USERF"],
                make_invalid=True,
            )[0]
        ],
    }

    setup_info["subjects_to_encoded_visas"] = subjects_to_encoded_visas

    subjects_to_passports = get_subjects_to_passports(
        subjects_to_encoded_visas, kid=kid, rsa_private_key=rsa_private_key
    )

    setup_info["subjects_to_passports"] = subjects_to_passports

    def get_userinfo_for_user(*args, **kwargs):
        # username is the access token only b/c of the way the mocks are setup
        username = args[0]["access_token"]

        # sub is likely different than username
        sub = f"sub-{username}-1234"
        userinfo_response = {
            "sub": sub,
            "name": "",
            "preferred_username": "someuser@era.com",
            "UID": "",
            "UserID": username,
            "email": "",
        }
        subject_to_passports = subjects_to_passports.get(sub) or {}
        userinfo_response["passport_jwt_v11"] = subject_to_passports.get(
            "encoded_passport"
        )
        return userinfo_response

    mock_userinfo.side_effect = get_userinfo_for_user
    return setup_info


@pytest.mark.parametrize("syncer", ["cleversafe", "google"], indirect=True)
@mock.patch("fence.resources.openid.ras_oauth2.RASOauth2Client.get_userinfo")
@mock.patch("fence.resources.openid.ras_oauth2.RASOauth2Client.get_access_token")
@mock.patch(
    "fence.resources.openid.ras_oauth2.RASOauth2Client.get_value_from_discovery_doc"
)
def test_user_sync_with_visa_sync_job(
    mock_discovery,
    mock_get_token,
    mock_userinfo,
    syncer,
    db_session,
    storage_client,
    monkeypatch,
    kid,
    rsa_public_key,
    rsa_private_key,
    mock_arborist_requests,
    no_app_context_no_public_keys,
):
    """
    Test that visas and authorization from them only get added to the database
    after visa sync job and not by usersync alone. Ensure usersync does not
    alter visa information.

    NOTE: syncer above creates users as if they already exist before this usersync
          and they have a specified IdP == RAS (e.g. they should get visas synced)
    """
    setup_info = setup_ras_sync_testing(
        mock_discovery,
        mock_get_token,
        db_session,
        rsa_private_key,
        kid,
        mock_userinfo,
        mock_arborist_requests,
    )

    # Usersync
    syncer.sync()

    users_after = db_session.query(models.User).all()

    # 5 from user.yaml, 6 from fake dbgap SFTP
    assert len(users_after) == 11

    for user in users_after:
        if user.username in setup_info["usernames_to_ras_subjects"]:
            # at this point, we will mock a login event by the user (at which point we'd get
            # a refresh token we can update visas with later)
            fake_ras_login(
                user.username,
                setup_info["usernames_to_ras_subjects"][user.username],
                db_session=db_session,
            )

        # make sure no one has visas yet
        assert not user.ga4gh_visas_v1

    # use refresh tokens from users to call access token polling "fence-create update-visa"
    # and sync authorization from visas
    job = TokenAndAuthUpdater()
    job.pkey_cache = {
        "https://stsstg.nih.gov": {
            kid: rsa_public_key,
        }
    }
    loop = asyncio.new_event_loop()

    try:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(job.update_tokens(db_session))
    finally:
        loop.close()
        asyncio.set_event_loop(None)

    users_after_visas_sync = db_session.query(models.User).all()

    # now let's check that actual authorization / visas got added as expected
    valid_user = models.query_for_user(session=db_session, username="TESTUSERB")

    user_with_invalid_visa_also_in_telemetry_file = models.query_for_user(
        session=db_session, username="TESTUSERD"
    )

    user_with_invalid_visa_also_in_telemetry_file_2 = models.query_for_user(
        session=db_session, username="USERF"
    )

    user_with_expired_visa_also_in_telemetry_file = models.query_for_user(
        session=db_session,
        username="test_user1@gmail.com",
    )

    # make sure no access or visas for users not expected to have any
    assert (
        user_with_invalid_visa_also_in_telemetry_file
        and len(user_with_invalid_visa_also_in_telemetry_file.ga4gh_visas_v1) == 0
    )
    assert (
        user_with_invalid_visa_also_in_telemetry_file_2
        and len(user_with_invalid_visa_also_in_telemetry_file_2.ga4gh_visas_v1) == 0
    )
    assert (
        user_with_expired_visa_also_in_telemetry_file
        and len(user_with_expired_visa_also_in_telemetry_file.ga4gh_visas_v1) == 0
    )

    assert valid_user and valid_user.ga4gh_visas_v1
    assert len(valid_user.ga4gh_visas_v1) == 1
    assert (
        valid_user.ga4gh_visas_v1[0].ga4gh_visa
        in setup_info["subjects_to_encoded_visas"][
            setup_info["usernames_to_ras_subjects"][valid_user.username]
        ]
    )


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_sync_grant_arborist_policies_check_add_and_revoke(
    syncer,
    db_session,
    monkeypatch,
):
    """
    Test that the arborist policies are added and revoked correctly
    """

    syncer.arborist_client = MagicMock()

    user_existing_policies = [
        {"policy": "phs000178.c1-read"},
        {"policy": "phs000178.c1-read-storage"},
        {"policy": "phs000179.c1-read"},
        {"policy": "phs000179.c1-read-storage"},
        {"policy": "phs000180.c1-read"},
        {"policy": "phs000180.c1-read-storage"},
    ]

    syncer.arborist_client.get_user.return_value = {"policies": user_existing_policies}

    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies={
            "phs000178.c1-read",
            "phs000178.c1-read-storage",
            "phs000179.c1-read",
            "phs000179.c1-read-storage",
            "phs000181.c1-read",
            "phs000181.c1-read-storage",
        },
        user_yaml=None,
        expires=10,
    )
    # Check if correct policies were added
    expected_added_policies = {
        "phs000181.c1-read",
        "phs000181.c1-read-storage",
    }

    syncer.arborist_client.grant_bulk_user_policy.assert_called_once_with(
        "TESTUSERB", expected_added_policies, 10
    )

    # Check if correct policies were revoked
    expected_revoke_calls = [
        call("TESTUSERB", "phs000180.c1-read", raise_on_error=True),
        call("TESTUSERB", "phs000180.c1-read-storage", raise_on_error=True),
    ]

    syncer.arborist_client.revoke_user_policy.assert_has_calls(
        expected_revoke_calls, any_order=True
    )

    assert syncer.arborist_client.revoke_user_policy.call_count == 2


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_sync_grant_arborist_policies_check_revoke_all(
    syncer,
    db_session,
    monkeypatch,
):
    """
    Test that all arborist policies are revoked correctly for a user.
    """

    syncer.arborist_client = MagicMock()

    user_existing_policies = [
        {"policy": "phs000178.c1-read"},
        {"policy": "phs000178.c1-read-storage"},
        {"policy": "phs000179.c1-read"},
        {"policy": "phs000179.c1-read-storage"},
    ]

    syncer.arborist_client.get_user.return_value = {"policies": user_existing_policies}

    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies=set(),
        user_yaml=None,
        expires=10,
    )

    syncer.arborist_client.revoke_all_policies_for_user.assert_called_once_with(
        "TESTUSERB"
    )


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize("remove_users_with_no_policies", [True, False])
def test_sync_grant_arborist_policies_remove_users_with_no_policies(
    syncer,
    db_session,
    monkeypatch,
    remove_users_with_no_policies,
):
    """
    Test that a user without any access is deleted if `remove_users_with_no_policies` is True.
    """

    syncer.arborist_client = MagicMock()

    # the user has no new policies and no existing policies
    syncer.arborist_client.get_user.return_value = {"policies": []}
    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies=set(),
        user_yaml=None,
        remove_users_with_no_policies=remove_users_with_no_policies,
    )

    if remove_users_with_no_policies:
        syncer.arborist_client.delete_user.assert_called_once_with("TESTUSERB")
    else:
        syncer.arborist_client.delete_user.assert_not_called()


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize(
    "visa_expires_in, expect_deleted",
    [
        (None, True),  # no visas
        (-1000, True),  # only an expired visa
        (1000, False),  # an unexpired visa
    ],
)
def test_sync_grant_arborist_policies_keeps_user_with_unexpired_visas(
    syncer,
    db_session,
    visa_expires_in,
    expect_deleted,
):
    """
    Test that a user with no usersync granted policies is not deleted from Arborist if they hold an active visa.
    """
    fence_user = models.User(username="TESTUSERB")
    if visa_expires_in is not None:
        fence_user.ga4gh_visas_v1.append(
            models.GA4GHVisaV1(
                ga4gh_visa="encoded-visa",
                source="https://stsstg.nih.gov/passport/dbgap",
                type="https://ras.nih.gov/visas/v1.1",
                asserted=int(time.time()),
                expires=int(time.time()) + visa_expires_in,
            )
        )

    syncer.arborist_client = MagicMock()
    syncer.arborist_client.get_user.return_value = {"policies": []}

    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies=set(),
        user_yaml=None,
        remove_users_with_no_policies=True,
        fence_user=fence_user,
    )

    if expect_deleted:
        syncer.arborist_client.delete_user.assert_called_once_with("TESTUSERB")
    else:
        syncer.arborist_client.delete_user.assert_not_called()
        syncer.arborist_client.revoke_all_policies_for_user.assert_called_once_with(
            "TESTUSERB"
        )


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_update_authz_in_arborist_keeps_visa_only_user(syncer, db_session):
    """
    Test that a full sync does not delete a visa-only user from Arborist when their visa grant
    is missing from Arborist, while still deleting a user with no access at all.
    """
    visa_user = models.User(username="visa_only_user")
    visa_user.ga4gh_visas_v1.append(
        models.GA4GHVisaV1(
            ga4gh_visa="encoded-visa",
            source="https://stsstg.nih.gov/passport/dbgap",
            type="https://ras.nih.gov/visas/v1.1",
            asserted=int(time.time()),
            expires=int(time.time()) + 1000,
        )
    )
    db_session.add_all([visa_user, models.User(username="no_access_user")])
    db_session.commit()

    syncer.arborist_client = MagicMock()
    syncer.arborist_client.get_users.return_value.json = {
        "users": [{"name": "visa_only_user"}, {"name": "no_access_user"}]
    }
    syncer.arborist_client.get_user.return_value = {"policies": []}

    assert syncer._update_authz_in_arborist(db_session, {}, user_yaml=None)

    syncer.arborist_client.delete_user.assert_called_once_with("no_access_user")


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_sync_grant_arborist_policies_check_no_calls_made(
    syncer,
    db_session,
    monkeypatch,
):
    """
    Test that no calls are made to arborist if there are no policies to add or revoke.
    """

    syncer.arborist_client = MagicMock()

    user_existing_policies = [
        {"policy": "phs000178.c1-read"},
        {"policy": "phs000178.c1-read-storage"},
        {"policy": "phs000179.c1-read"},
        {"policy": "phs000179.c1-read-storage"},
    ]

    syncer.arborist_client.get_user.return_value = {"policies": user_existing_policies}

    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies={
            "phs000178.c1-read",
            "phs000178.c1-read-storage",
            "phs000179.c1-read",
            "phs000179.c1-read-storage",
        },
        user_yaml=None,
        expires=10,
    )

    syncer.arborist_client.grant_bulk_user_policy.assert_not_called()
    syncer.arborist_client.revoke_user_policy.assert_not_called()
    syncer.arborist_client.revoke_all_policies_for_user.assert_not_called()


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_sync_grant_arborist_policies_arborist_errors(
    syncer,
    db_session,
    monkeypatch,
):
    """
    Test that arborist errors are handled correctly when getting user's current policies.
    """

    syncer.arborist_client = MagicMock()

    user_policies = {
        "phs000178.c1-read",
        "phs000178.c1-read-storage",
        "phs000179.c1-read",
        "phs000179.c1-read-storage",
        "phs000181.c1-read",
        "phs000181.c1-read-storage",
    }

    # Simulate an error when trying to get user policies
    syncer.arborist_client.get_user.side_effect = ArboristError("Arborist error", 500)

    syncer._grant_arborist_policies(
        username="TESTUSERB",
        incoming_policies=set(user_policies),
        user_yaml=None,
        expires=10,
    )

    # Ensure no policies were granted or revoked due to the error
    syncer.arborist_client.grant_bulk_user_policy.assert_called_once_with(
        "TESTUSERB",
        user_policies,
        10,
    )
    syncer.arborist_client.revoke_user_policy.assert_not_called()
    syncer.arborist_client.revoke_all_policies_for_user.assert_called_once_with(
        "TESTUSERB"
    )


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize("code", [400, 401])
def test_sync_grant_arborist_policies_skips_unrevokable_policies(
    syncer, db_session, code
):
    """
    Test that a policy Arborist refuses to revoke because the user gets it through a group
    (400) or another authz provider granted it (401) is skipped: the other stale policies
    are still revoked, and the user's policies are not all revoked and granted again.
    """
    syncer.arborist_client = MagicMock()
    syncer.arborist_client.get_user.return_value = {
        "policies": [
            {"policy": "kept"},
            {"policy": "unrevokable"},
            {"policy": "stale_a"},
            {"policy": "stale_b"},
        ]
    }

    def revoke_user_policy(username, policy, raise_on_error=False):
        if policy == "unrevokable":
            raise ArboristError("could not revoke policy", code)
        return True

    syncer.arborist_client.revoke_user_policy.side_effect = revoke_user_policy

    syncer._grant_arborist_policies(
        username="TESTUSERB", incoming_policies={"kept"}, user_yaml=None, expires=10
    )

    syncer.arborist_client.revoke_user_policy.assert_has_calls(
        [
            call("TESTUSERB", policy, raise_on_error=True)
            for policy in ("unrevokable", "stale_a", "stale_b")
        ],
        any_order=True,
    )
    syncer.arborist_client.revoke_all_policies_for_user.assert_not_called()
    syncer.arborist_client.grant_bulk_user_policy.assert_not_called()


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize("failing_policy", ["stale_a", "stale_b", "stale_c"])
@pytest.mark.parametrize(
    "failure",
    [ArboristError("Arborist error", 500), ArboristError("not found", 404), None],
    ids=["raises-500", "raises-404", "returns-none"],
)
def test_sync_grant_arborist_policies_failed_revoke_revokes_all(
    syncer, db_session, failing_policy, failure
):
    """
    Test that if any single policy revoke fails for another reason than the policy being
    assigned through a group or by another authz provider, all of the user's policies are
    revoked and the incoming policies are granted again (fail secure), whatever the revoke
    order.
    """
    syncer.arborist_client = MagicMock()
    syncer.arborist_client.get_user.return_value = {
        "policies": [
            {"policy": "kept"},
            {"policy": "stale_a"},
            {"policy": "stale_b"},
            {"policy": "stale_c"},
        ]
    }

    def revoke_user_policy(username, policy, raise_on_error=False):
        if policy != failing_policy:
            return True
        if failure is None:
            return None
        raise failure

    syncer.arborist_client.revoke_user_policy.side_effect = revoke_user_policy

    syncer._grant_arborist_policies(
        username="TESTUSERB", incoming_policies={"kept"}, user_yaml=None, expires=10
    )

    syncer.arborist_client.revoke_all_policies_for_user.assert_called_once_with(
        "TESTUSERB"
    )
    syncer.arborist_client.grant_bulk_user_policy.assert_called_once_with(
        "TESTUSERB", {"kept"}, 10
    )


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
@pytest.mark.parametrize(
    "revoke_all_result",
    [None, ArboristError("Arborist error", 500)],
    ids=["returns-none", "raises"],
)
def test_sync_grant_arborist_policies_failed_revoke_all_stops_sync(
    syncer, db_session, revoke_all_result
):
    """
    Test that if a single policy revoke fails and the fallback revoke-all also fails, an
    exception is raised so the sync stops, and no policies are granted.
    """
    syncer.arborist_client = MagicMock()
    syncer.arborist_client.get_user.return_value = {
        "policies": [{"policy": "kept"}, {"policy": "stale"}]
    }
    syncer.arborist_client.revoke_user_policy.side_effect = ArboristError(
        "Arborist error", 500
    )
    if isinstance(revoke_all_result, Exception):
        syncer.arborist_client.revoke_all_policies_for_user.side_effect = (
            revoke_all_result
        )
    else:
        syncer.arborist_client.revoke_all_policies_for_user.return_value = (
            revoke_all_result
        )

    with pytest.raises(Exception, match="Could not revoke all policies"):
        syncer._grant_arborist_policies(
            username="TESTUSERB", incoming_policies={"kept"}, user_yaml=None
        )

    syncer.arborist_client.grant_bulk_user_policy.assert_not_called()


@pytest.mark.parametrize("syncer", ["google"], indirect=True)
def test_update_authz_in_arborist_does_not_revoke_all_for_unrevokable_policies(
    syncer, db_session
):
    """
    Test that a full sync only revokes the user's stale policy when the user also has
    policies that usersync cannot revoke (built-in group, other group, GA4GH visa).
    It must not revoke all of the user's policies and grant them again.
    """
    direct = {
        "programs.phs000178.c1-read": "user-sync",  # from user_projects
        "workspace": "user-sync",  # from user.yaml `policies`
        "programs.phs000999.c1-read": "user-sync",  # stale: should be revoked
        "visa_policy_hash": "GA4GH",  # granted by the visa flow
    }
    group_policies = {
        "open_data_reader",  # built-in `logged-in` group (user.yaml all_users_policies)
        "group_policy",  # another Arborist group the user is in
    }
    syncer.arborist_client = _fake_arborist_with_provider_semantics(
        direct, group_policies
    )
    syncer.arborist_client.get_users.return_value.json = {
        "users": [{"name": "testuserb"}]
    }
    user_yaml = UserYAML(
        policies={"testuserb": ["workspace"]},
        authz={"all_users_policies": ["open_data_reader"]},
        project_to_resource={"phs000178.c1": "/programs/phs000178.c1"},
    )

    assert syncer._update_authz_in_arborist(
        db_session, {"testuserb": {"phs000178.c1": {"read"}}}, user_yaml=user_yaml
    )

    syncer.arborist_client.revoke_all_policies_for_user.assert_not_called()
    syncer.arborist_client.grant_bulk_user_policy.assert_not_called()
    assert direct == {
        "programs.phs000178.c1-read": "user-sync",
        "workspace": "user-sync",
        "visa_policy_hash": "GA4GH",
    }


@pytest.mark.parametrize("syncer", ["google", "cleversafe"], indirect=True)
def test_sync_single_user_visas_updates_arborist_with_child_study(
    syncer,
    db_session,
    monkeypatch,
):
    """
    Verify that sync_single_user_visas updates arborist with child study permissions based on
    parent_to_child_studies_mapping
    """

    parent_to_child_studies_mapping = {"phs000991": ["phs099991"]}
    monkeypatch.setattr(
        syncer, "parent_to_child_studies_mapping", parent_to_child_studies_mapping
    )

    user = models.User(username="testuser")
    user.id = 123

    visa = MagicMock()
    visa.ga4gh_visa = "encoded-visa"
    visa.expires = int(time.time()) + 1000

    fake_visa_type = MagicMock()
    fake_visa_type._parse_single_visa.return_value = (
        {
            "phs000991.c1": ["read", "read-storage"],
        },
        {},
    )

    monkeypatch.setattr(
        syncer, "_pick_sync_type", MagicMock(return_value=fake_visa_type)
    )
    monkeypatch.setattr(syncer, "sync_to_storage_backend", MagicMock())

    expected_user_projects = {
        "testuser": {
            "phs000991.c1": {"read", "read-storage"},
            "phs099991.c1": {"read", "read-storage"},
        }
    }

    syncer.arborist_client = MagicMock()
    syncer._update_authz_in_arborist = MagicMock(return_value=True)

    syncer.sync_single_user_visas(
        user=user,
        ga4gh_visas=[visa],
        sess=db_session,
    )

    actual_user_projects = syncer._update_authz_in_arborist.call_args.args[1]
    assert actual_user_projects == expected_user_projects
    assert "phs099991.c1" in actual_user_projects["testuser"]
